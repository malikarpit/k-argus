import base64
import hashlib
import json
import struct
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

CANDIDATE = Path(__file__).resolve().parents[3]
REPO_ROOT = Path("/Users/arpit/projects/k-mesh")
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(CANDIDATE))
from testbed.phase2.guest import d06_reconcile
from testbed.phase2.guest import d08_test_d2_032_controller as pep
from testbed.phase2.guest import d08_test_d2_032_evidence as verifier


def _varint(value):
    output = bytearray()
    while value > 0x7f:
        output.append((value & 0x7f) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def _v(field, value):
    return _varint(field << 3) + _varint(value)


def _b(field, value):
    return _varint((field << 3) | 2) + _varint(len(value)) + value


def _public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _key_id(public):
    return d06_reconcile.blake3(public)[:16].hex()


def _pae(kind, payload):
    raw = kind.encode()
    return b"DSSEv1 " + str(len(raw)).encode() + b" " + raw + b" " + str(len(payload)).encode() + b" " + payload


def _anchor(node):
    suffix = int(node[-2:])
    boot = f"123e4567-e89b-12d3-a456-4266141740{suffix:02x}".encode()
    return (_b(1, boot) + _b(2, str(1000 + suffix).encode()) + _v(3, 1000000 + suffix) +
            _v(4, 2000 + suffix) + _v(5, 4026531840))


def _o5(node, key, nonce_serial):
    suffix = int(node[-2:])
    anchor = _anchor(node)
    bounds = _v(1, 1000) + _v(3, 1)
    epochs = _v(1, 1) + _v(2, 1)
    validity = _v(1, 1700000000000000000) + _v(2, 1700000005000000000)
    clock = _v(1, 1700000000000000000) + _v(2, 1) + _b(4, b"123e4567-e89b-12d3-a456-426614174000") + _v(5, 1)
    challenge = _b(1, b"x" * 16) + _v(2, 1000000) + _v(3, 1000)
    payload = b"".join((_b(1, f"123e4567-e89b-12d3-a456-4266141740{suffix:02x}".encode()),
        _b(2, f"authority-{node}".encode()), _b(3, f"spiffe://kargus.mesh/node/{node}".encode()),
        _b(4, b"p" * 32), _b(5, anchor), _v(6, 1), _b(7, b"d" * 32), _b(8, bounds),
        _b(9, b"sha256:" + b"a" * 64), _b(10, epochs), _b(11, validity), _v(12, 1),
        _b(13, f"123e4567-e89b-12d3-a456-42661417{suffix * 2 + nonce_serial:04x}".encode()), _v(14, 1),
        _b(15, f"undo-{node}".encode()), _b(18, clock), _v(19, 1), _b(20, challenge),
        _v(21, 7), _v(22, 6), _v(23, 1), _v(24, 1)))
    pae = _pae(verifier.O5_TYPE, payload)
    signature = key.sign(pae)
    sigrow = _b(1, _key_id(_public(key)).encode()) + _b(2, signature)
    frame = _b(1, verifier.O5_TYPE.encode()) + _b(2, payload) + _b(3, sigrow)
    pep._validate_o5_payload(payload)
    return frame, hashlib.sha256(payload).hexdigest()


def _event(node):
    message = d06_reconcile.load_messages()["kargus.v1.ObservationEvent"]()
    message.event_id = f"event-{node}"
    message.kernel_sequence = int(node[-2:])
    message.syscall_type = 1
    message.temporal.event_time_ns = 100
    message.temporal.observe_time_ns = 200
    message.temporal.receive_time_ns = 300
    message.temporal.process_time_ns = 400
    message.temporal.validity_time_ns = 500
    message.exec.anchor.ParseFromString(_anchor(node))
    message.exec.binary_path = "/usr/bin/true"
    message.exec.parent_pid = 1
    return message.SerializeToString(deterministic=True)


def _audit(node,outcome,capability_id,serial):
    audit_id=f"123e4567-e89b-42d3-a456-42661417{serial:04x}"
    proposal_id = f"proposal-{node}".encode()
    def prefix(value):
        return len(value).to_bytes(4, "big") + value
    preimage = (b"KARGUS-AUDIT-V2\x00" + prefix(audit_id.encode()) + prefix(capability_id.encode())
                + prefix(proposal_id) + outcome.to_bytes(4, "big") + (1000 + serial).to_bytes(8, "big")
                + (10).to_bytes(8, "big") + prefix(node.encode()) + bytes(32) + bytes(4) + (1).to_bytes(8, "big"))
    return b"".join((_b(1,audit_id.encode()),_b(2,capability_id.encode()),_b(3,proposal_id),
        _v(4,outcome),_v(5,1000+serial),_v(6,10),_b(7,node.encode()),_b(8,bytes(32)),
        _b(9,d06_reconcile.blake3(preimage)),_v(11,1)))


def _envelope(payload, key, key_id):
    sig = key.sign(_pae(verifier.OBSERVATION_TYPE, payload))
    return json.dumps({"payloadType": verifier.OBSERVATION_TYPE,
                       "payload": base64.b64encode(payload).decode(),
                       "signatures": [{"keyId": key_id, "sig": base64.b64encode(sig).decode()}]},
                      sort_keys=True, separators=(",", ":")).encode()


class CaptureBundleFixture:
    def __init__(self, root):
        self.root = Path(root)
        self.run_id = "a" * 32
        self.node_keys = {}
        self.source_keys = {role: Ed25519PrivateKey.generate() for role in set(verifier.STAGE_SOURCE.values())}
        nodes = {}
        for i, node in enumerate(verifier.NODES, 1):
            observer = Ed25519PrivateKey.generate()
            auth = Ed25519PrivateKey.generate()
            opub, apub = _public(observer), _public(auth)
            self.node_keys[node] = (observer, auth)
            nodes[node] = {
                "node_id": node, "boot_id": f"123e4567-e89b-12d3-a456-4266141740{i:02x}",
                "target_anchor_sha256": hashlib.sha256(_anchor(node)).hexdigest(), "service_source_sha256": f"{i+10:064x}",
                "expected_action_type": 1, "expected_policy_epoch": 1, "expected_target_incarnation": 1, "pep_id": node,
                "presenter_id": f"spiffe://kargus.mesh/node/{node}",
                "observer": {"key_id": _key_id(opub), "public_key_hex": opub.hex()},
                "authority": {"key_id": _key_id(apub), "public_key_hex": apub.hex()},
            }
        sources = {}
        for role, key in self.source_keys.items():
            pub = _public(key)
            sources[role] = {"key_id": _key_id(pub), "public_key_hex": pub.hex()}
        self.trust = {"schema": verifier.MAP_SCHEMA, "run_id": self.run_id,
                      "nodes": nodes, "receipt_sources": sources}
        self.map_bytes = json.dumps(self.trust, sort_keys=True, separators=(",", ":")).encode()
        (self.root / "trust-map.json").write_bytes(self.map_bytes)
        self.bundle = {"schema": verifier.BUNDLE_SCHEMA, "run_id": self.run_id, "nodes": {}}
        self._make_nodes()
        (self.root / "capture-bundle.json").write_text(json.dumps(self.bundle, sort_keys=True, separators=(",", ":")))

    def _make_nodes(self):
        for node in verifier.NODES:
            observer, auth = self.node_keys[node]
            pin = self.trust["nodes"][node]
            event = _event(node)
            observation = _envelope(event, observer, pin["observer"]["key_id"])
            wrong, wrong_sha = _o5(node, observer, 0)
            positive, positive_sha = _o5(node, auth, 1)
            wrong_fields = pep._validate_o5_payload(pep._parse_capability_envelope(wrong)[1])
            positive_fields = pep._validate_o5_payload(pep._parse_capability_envelope(positive)[1])
            wrong_cap_id = bytes(wrong_fields[1][0]).decode()
            positive_cap_id = bytes(positive_fields[1][0]).decode()
            wrong_audit = _audit(node, 3, wrong_cap_id, 10)
            positive_audit = _audit(node, 20, positive_cap_id, 11)
            o4 = b"unsigned exact prechallenge O4 " + node.encode()
            artifacts = {
                "observation": observation,
                "custody": json.dumps({"schema":"kargus.d08.test-d2-032.custody.v1","node_id":node,
                                        "outcome":"ADMITTED_FOR_CUSTODY","evidence_payload_sha256":hashlib.sha256(event).hexdigest()},sort_keys=True).encode(),
                "o4": o4,
                "auth_issuance": json.dumps({"schema":"kargus.d08.test-d2-032.issuance.v1","node_id":node,
                    "o4_sha256":hashlib.sha256(o4).hexdigest(),"capability_frame_sha256":hashlib.sha256(positive).hexdigest(),
                    "issuer_key_id":pin["authority"]["key_id"]},sort_keys=True).encode(),
                "wrong_o5": wrong,
                "wrong_replay_before": self._replay(node, hashlib.sha256(b"123e4567-e89b-12d3-a456-42661417" + f"{int(node[-2:]) * 2:04x}".encode()).hexdigest()),
                "wrong_effect_before": self._effect(node),
                "wrong_pep_reply": (3).to_bytes(4,"big",signed=True)+bytes(4)+(10).to_bytes(8,"big")+wrong_audit,
                "wrong_audit": wrong_audit,
                "wrong_replay_after": self._replay(node, hashlib.sha256(b"123e4567-e89b-12d3-a456-42661417" + f"{int(node[-2:]) * 2:04x}".encode()).hexdigest()),
                "wrong_effect_after": self._effect(node),
                "positive_o5": positive,
                "positive_replay_before": self._replay(node, hashlib.sha256(b"123e4567-e89b-12d3-a456-42661417" + f"{int(node[-2:]) * 2 + 1:04x}".encode()).hexdigest()),
                "positive_effect_before": self._effect(node),
                "positive_pep_reply": (20).to_bytes(4,"big",signed=True)+bytes(4)+(10).to_bytes(8,"big")+positive_audit,
                "positive_audit": positive_audit,
                "positive_replay_after": self._replay(node, hashlib.sha256(b"123e4567-e89b-12d3-a456-42661417" + f"{int(node[-2:]) * 2 + 1:04x}".encode()).hexdigest()),
                "positive_effect_after": self._effect(node),
            }
            witnesses = []
            for seq, stage in enumerate(verifier.STAGES, 1):
                raw = artifacts[stage]
                rel = f"{node}/{stage}.bin"
                path = self.root / rel
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(raw)
                digest = hashlib.sha256(raw).hexdigest()
                stamp = seq * 1_000_000
                metadata = {"schema": verifier.RECEIPT_SCHEMA, "run_id": self.run_id,
                            "node_id": node, "boot_id": pin["boot_id"],
                            "target_anchor_sha256": pin["target_anchor_sha256"],
                            "service_source_sha256": pin["service_source_sha256"],
                            "stage": stage, "sequence": seq,
                            "boottime_ns": stamp, "artifact_sha256": digest}
                kind = verifier.RECEIPT_TYPE
                payload = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode()
                sig = self.source_keys[verifier.STAGE_SOURCE[stage]].sign(_pae(kind,payload))
                receipt = {"payload_type":kind,"payload_b64":base64.b64encode(payload).decode(),
                           "key_id":self.trust["receipt_sources"][verifier.STAGE_SOURCE[stage]]["key_id"],
                           "signature_b64":base64.b64encode(sig).decode()}
                witnesses.append({"path":rel,"sha256":digest,"sequence":seq,"boottime_ns":stamp,"receipt":receipt})
            self.bundle["nodes"][node] = {"node_id":node,"witnesses":witnesses}

    def _replay(self, node, nonce_sha):
        return json.dumps({"schema":"kargus.d08.test-d2-032.replay-readback.v1","node_id":node,
            "capability_nonce_sha256":nonce_sha,"nonce_state":"UNSPENT","durable_state_sha256":"3"*64},
            sort_keys=True).encode()

    def _effect(self, node):
        return json.dumps({"schema":"kargus.d08.test-d2-032.effect-readback.v1","node_id":node,
            "cgroup_frozen":"0","owner_map_sha256":"1"*64,"target_map_sha256":"2"*64},sort_keys=True).encode()

    def save_bundle(self):
        (self.root / "capture-bundle.json").write_text(json.dumps(self.bundle, sort_keys=True, separators=(",", ":")))

    def replace_stage(self,node,stage,raw, resign=True):
        packet=self.bundle["nodes"][node]
        entry=packet["witnesses"][verifier.STAGES.index(stage)]
        (self.root/entry["path"]).write_bytes(raw)
        entry["sha256"]=hashlib.sha256(raw).hexdigest()
        pin=self.trust["nodes"][node]
        metadata={"schema":verifier.RECEIPT_SCHEMA,"run_id":self.run_id,"node_id":node,
                  "boot_id":pin["boot_id"],"target_anchor_sha256":pin["target_anchor_sha256"],
                  "service_source_sha256":pin["service_source_sha256"],"stage":stage,
                  "sequence":entry["sequence"],"boottime_ns":entry["boottime_ns"],"artifact_sha256":entry["sha256"]}
        payload=json.dumps(metadata,sort_keys=True,separators=(",",":")).encode()
        role=verifier.STAGE_SOURCE[stage]; key=self.source_keys[role]
        entry["receipt"]={"payload_type":verifier.RECEIPT_TYPE,"payload_b64":base64.b64encode(payload).decode(),
            "key_id":self.trust["receipt_sources"][role]["key_id"],
            "signature_b64":base64.b64encode(key.sign(_pae(verifier.RECEIPT_TYPE,payload))).decode()}
        self.save_bundle()


class TestD08TestD2032Evidence(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.packet=CaptureBundleFixture(self.root)
        self.pin=hashlib.sha256(self.packet.map_bytes).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_full_ten_node_bundle_is_only_host_join_verified(self):
        result=verifier.verify_bundle(self.root,self.pin)
        self.assertEqual(result["status"],"HOST_BUNDLE_JOIN_VERIFIED")
        self.assertEqual(result["node_count"],10)
        self.assertEqual(result["acceptance"],"NOT_RUN")
        self.assertEqual(result["native_comparability"],"NOT_ESTABLISHED")
        self.assertEqual(result["observer_key_sharing"],[[node] for node in verifier.NODES])
        self.assertEqual(result["nodes"]["node-01"]["wrong_pep_outcome"],"RejectedSignatureInvalid")
        self.assertEqual(result["nodes"]["node-01"]["positive_pep_outcome"],"RejectedChallengeMismatch")

    def test_artifact_reader_rejects_symlinked_components_and_hardlinks(self):
        outside=self.root.parent/"d08-evidence-outside.bin"
        outside.write_bytes(b"outside")
        try:
            (self.root/"alias").symlink_to(outside)
            with self.assertRaisesRegex(verifier.EvidenceError,"symlink/alias"):
                verifier._read_confined(self.root,"alias")
            outside_dir=self.root.parent/"d08-evidence-outside-dir"
            outside_dir.mkdir(exist_ok=True)
            (outside_dir/"payload.bin").write_bytes(b"outside")
            (self.root/"alias-dir").symlink_to(outside_dir, target_is_directory=True)
            with self.assertRaisesRegex(verifier.EvidenceError,"symlink/alias"):
                verifier._read_confined(self.root,"alias-dir/payload.bin")
            (outside_dir/"payload.bin").unlink(missing_ok=True)
            outside_dir.rmdir()
            regular=self.root/"single.bin"
            regular.write_bytes(b"single")
            (self.root/"hardlink.bin").hardlink_to(regular)
            with self.assertRaisesRegex(verifier.EvidenceError,"singly-linked"):
                verifier._read_confined(self.root,"hardlink.bin")
        finally:
            outside.unlink(missing_ok=True)

    def test_artifact_reader_rejects_oversize_before_read(self):
        path=self.root/"large.bin"
        path.write_bytes(bytes(verifier.MAX_ARTIFACT+1))
        with self.assertRaisesRegex(verifier.EvidenceError,"bounded singly-linked"):
            verifier._read_confined(self.root,"large.bin")

    def test_external_map_pin_is_required(self):
        with self.assertRaisesRegex(verifier.EvidenceError,"externally supplied"):
            verifier.verify_bundle(self.root,"0"*64)

    def test_missing_node_is_not_a_partial_pass(self):
        del self.packet.bundle["nodes"]["node-10"]
        self.packet.save_bundle()
        with self.assertRaisesRegex(verifier.EvidenceError,"all ten"):
            verifier.verify_bundle(self.root,self.pin)

    def test_observation_tampering_fails_even_if_manifest_hash_is_updated(self):
        entry=self.packet.bundle["nodes"]["node-01"]["witnesses"][0]
        path=self.root/entry["path"]
        envelope=json.loads(path.read_bytes())
        payload=bytearray(base64.b64decode(envelope["payload"]))
        payload[0] ^= 1
        envelope["payload"]=base64.b64encode(payload).decode()
        self.packet.replace_stage("node-01","observation",json.dumps(envelope,sort_keys=True,separators=(",",":")).encode())
        with self.assertRaisesRegex(verifier.EvidenceError,"signature"):
            verifier.verify_bundle(self.root,self.pin)

    def test_role_outcome_cannot_be_replaced_by_self_reported_boolean(self):
        self.packet.replace_stage("node-01","wrong_pep_reply",json.dumps({"outcome":3,"passed":True}).encode())
        with self.assertRaisesRegex(verifier.EvidenceError,"PEP reply"):
            verifier.verify_bundle(self.root,self.pin)

    def test_replay_delta_fails(self):
        changed=json.loads(self.packet.bundle["nodes"]["node-01"]["witnesses"][9]["path"] and
                           (self.root/self.packet.bundle["nodes"]["node-01"]["witnesses"][9]["path"]).read_bytes())
        changed["durable_state_sha256"]="4"*64
        self.packet.replace_stage("node-01","wrong_replay_after",json.dumps(changed,sort_keys=True).encode())
        with self.assertRaisesRegex(verifier.EvidenceError,"replay state"):
            verifier.verify_bundle(self.root,self.pin)

    def test_effect_delta_fails(self):
        value=json.loads(self.packet._effect("node-01"))
        value["target_map_sha256"]="4"*64
        changed=json.dumps(value,sort_keys=True).encode()
        self.packet.replace_stage("node-01","wrong_effect_after",changed)
        with self.assertRaisesRegex(verifier.EvidenceError,"effect state"):
            verifier.verify_bundle(self.root,self.pin)

    def test_matching_frozen_readbacks_do_not_prove_no_effect(self):
        node = "node-01"
        value = json.loads(self.packet._effect(node))
        value["cgroup_frozen"] = "1"
        raw = json.dumps(value).encode()
        for stage in ("wrong_effect_before", "wrong_effect_after"):
            self.packet.replace_stage(node, stage, raw)
        with self.assertRaisesRegex(verifier.EvidenceError, "effect readback"):
            verifier.verify_bundle(self.root, self.pin)

    def test_target_incarnation_must_match_frozen_scope(self):
        self.packet.trust["nodes"]["node-01"]["expected_target_incarnation"] = 2
        raw = json.dumps(self.packet.trust).encode()
        (self.root / "trust-map.json").write_bytes(raw)
        with self.assertRaisesRegex(verifier.EvidenceError, "incarnation"):
            verifier.verify_bundle(self.root, hashlib.sha256(raw).hexdigest())

    def test_redisclosed_reply_without_matching_latency_is_rejected(self):
        node = "node-01"
        entry = self.packet.bundle["nodes"][node]["witnesses"][verifier.STAGES.index("wrong_pep_reply")]
        raw = (self.root / entry["path"]).read_bytes()
        self.packet.replace_stage(node, "wrong_pep_reply", raw[:8]+(11).to_bytes(8, "big")+raw[16:])
        with self.assertRaisesRegex(verifier.EvidenceError, "latency"):
            verifier.verify_bundle(self.root, self.pin)

    def test_verify_record_hash_even_with_matching_signed_reply(self):
        node = "node-01"
        entry = self.packet.bundle["nodes"][node]["witnesses"][verifier.STAGES.index("wrong_audit")]
        raw = bytearray((self.root / entry["path"]).read_bytes())
        raw[-3] ^= 1  # Last byte of the sealed record hash, before the fence field.
        changed = bytes(raw)
        self.packet.replace_stage(node, "wrong_audit", changed)
        header = (3).to_bytes(4, "big") + bytes(4) + (10).to_bytes(8, "big")
        self.packet.replace_stage(node, "wrong_pep_reply", header+changed)
        with self.assertRaisesRegex(verifier.EvidenceError, "V2 record hash"):
            verifier.verify_bundle(self.root, self.pin)

    def test_invalid_receipt_signature_fails(self):
        packet=self.packet.bundle["nodes"]["node-01"]["witnesses"][1]
        packet["receipt"]["signature_b64"]=base64.b64encode(bytes(64)).decode()
        self.packet.save_bundle()
        with self.assertRaisesRegex(verifier.EvidenceError,"receipt signature"):
            verifier.verify_bundle(self.root,self.pin)


def _auth_wal_bytes(entries, generation=0):
    header = bytearray(64)
    header[0:8] = b"KGSQWL01"
    struct.pack_into(">IIQ", header, 8, 1, 64, generation)
    header[24:56] = d06_reconcile.blake3(bytes(header[:24]))
    buf = bytearray(header)
    for magic, key_hex, value in entries:
        rec = bytearray(80)
        rec[0:8] = magic
        rec[8:40] = bytes.fromhex(key_hex)
        struct.pack_into(">Q", rec, 40, value)
        rec[48:80] = d06_reconcile.blake3(bytes(rec[:48]))
        buf.extend(rec)
    return bytes(buf)


def _pep_replay_wal_bytes(entries, generation=0):
    header = bytearray(64)
    header[0:8] = b"KGRWAL01"
    struct.pack_into(">IIQ", header, 8, 1, 64, generation)
    header[24:56] = d06_reconcile.blake3(bytes(header[:24]))
    buf = bytearray(header)
    for seq, key_hex, nonce_uuid in entries:
        rec = bytearray(96)
        rec[0:8] = b"KGRREC01"
        struct.pack_into(">Q", rec, 8, seq)
        rec[16:48] = bytes.fromhex(key_hex)
        rec[48:64] = uuid.UUID(nonce_uuid).bytes
        rec[64:96] = d06_reconcile.blake3(bytes(rec[:64]))
        buf.extend(rec)
    return bytes(buf)


def _extract_audit_hashes(raw):
    fields = pep._read_proto_message(raw, {1: 2, 2: 2, 3: 2, 4: 0, 5: 0, 6: 0, 7: 2, 8: 2, 9: 2, 10: 0, 11: 0})
    return int(fields[5][0]), bytes(fields[8][0]), bytes(fields[9][0])


def _audit_with_prev(node, outcome, capability_id, serial, prev_hash):
    audit_id = f"123e4567-e89b-12d3-a456-42661417{serial:04x}"
    proposal_id = f"proposal-{node}".encode()
    def prefix(value):
        return len(value).to_bytes(4, "big") + value
    ts = 1000 + serial
    preimage = (b"KARGUS-AUDIT-V2\x00" + prefix(audit_id.encode()) + prefix(capability_id.encode())
                + prefix(proposal_id) + outcome.to_bytes(4, "big", signed=True) + ts.to_bytes(8, "big")
                + (10).to_bytes(8, "big") + prefix(node.encode()) + prev_hash + bytes(4) + (1).to_bytes(8, "big"))
    curr_hash = d06_reconcile.blake3(preimage)
    raw = b"".join((
        _b(1, audit_id.encode()), _b(2, capability_id.encode()), _b(3, proposal_id),
        _v(4, outcome), _v(5, ts), _v(6, 10), _b(7, node.encode()),
        _b(8, prev_hash), _b(9, curr_hash), _v(11, 1),
    ))
    return raw, curr_hash


def _audit_wal_and_head(records, genesis=bytes(32)):
    wal = bytearray()
    for raw in records:
        ts, prev_hash, curr_hash = _extract_audit_hashes(raw)
        hdr = bytearray(84)
        hdr[0:8] = b"KGAUDT02"
        hdr[8:40] = prev_hash
        hdr[40:72] = curr_hash
        struct.pack_into(">QI", hdr, 72, ts, len(raw))
        wal.extend(hdr)
        wal.extend(raw)
    head_hash = _extract_audit_hashes(records[-1])[2] if records else genesis
    head = b"KGAUDH02" + len(records).to_bytes(8, "big") + head_hash
    return bytes(wal), head


def _local_archive_bytes(boot_id, payloads):
    capacity = 4096
    ring_bytes = capacity - 320
    data = bytearray(capacity)
    offset = 0
    for idx, raw in enumerate(payloads, 1):
        rec_hdr = bytearray(104)
        rec_hdr[0:4] = b"KAEV"
        struct.pack_into("<HHQQII", rec_hdr, 4, 1, 2, (104 + len(raw) + 7) & ~7, idx, len(raw), 0)
        rec_hdr[40:72] = d06_reconcile.blake3(raw)
        rec_hdr[72:104] = d06_reconcile.blake3(bytes(rec_hdr[:72]))
        pos = 320 + offset
        data[pos:pos + 104] = rec_hdr
        data[pos + 104:pos + 104 + len(raw)] = raw
        offset += (104 + len(raw) + 7) & ~7
    used = offset
    for slot, seq in ((0, 1), (160, 2)):
        sb = bytearray(160)
        sb[0:8] = b"KARGEV01"
        struct.pack_into("<QQQIIQQQQQQQQ", sb, 8, seq, capacity, ring_bytes, 65536, len(payloads),
                         0, used, used, len(payloads) + 1, 500, 100, 0, 0)
        sb[120:152] = d06_reconcile.blake3(bytes(sb[:120]))
        data[slot:slot + 160] = sb
    return bytes(data[:320 + used]), [(idx, 320 + 104) for idx in range(1, len(payloads) + 1)]


def _local_index_bytes(boot_id, identities):
    header = struct.pack("<8sQ36s44x", b"KARGRP01", 65536, boot_id.encode("ascii"))
    buf = bytearray(verifier.LOCAL_INDEX_BYTES)
    buf[0:len(header)] = header
    buf[len(header):len(header) + 32] = d06_reconcile.blake3(header)
    for i, (scope, key, seq) in enumerate(identities):
        parts = [v.encode("ascii") for v in (boot_id, scope, key)]
        identity = b"kargus-local-replay-v1\x00" + b"".join(
            struct.pack("<Q", len(raw)) + raw for raw in parts
        ) + struct.pack("<5Q", 1, 1, 1, seq, 1)
        rec = d06_reconcile.blake3(identity) + b"\xff" * 8
        off = 128 + i * 72
        buf[off:off + 40] = rec
        buf[off + 40:off + 72] = d06_reconcile.blake3(rec)
    return bytes(buf)


def _trace_text(cgroup_ids, frozen_val=None):
    lines = ["# tracer: nop"]
    for idx, cg in enumerate(cgroup_ids):
        lines.append(f"cgroup_notify_populated: root=0 id={cg} level=2 path=/leaf val=1")
        if frozen_val is not None and idx == 0:
            lines.append(f"cgroup_notify_frozen: root=0 id={cg} level=2 path=/leaf val={frozen_val}")
    count = len(lines) - 1
    lines.append(f"# entries-in-buffer/entries-written: {count}/{count}")
    return "\n".join(lines) + "\n"


class NativeBundleFixture(CaptureBundleFixture):
    def _make_nodes(self):
        super()._make_nodes()
        for idx, node in enumerate(verifier.NODES, 1):
            pin = self.trust["nodes"][node]
            boot = pin["boot_id"]
            # Rebind wrong_audit & positive_audit as a real chained V2 audit sequence.
            pos_raw = (self.root / f"{node}/positive_o5.bin").read_bytes()
            wrong_raw = (self.root / f"{node}/wrong_o5.bin").read_bytes()
            wrong_fields = pep._validate_o5_payload(pep._parse_capability_envelope(wrong_raw)[1])
            pos_fields = pep._validate_o5_payload(pep._parse_capability_envelope(pos_raw)[1])
            wrong_cap = bytes(wrong_fields[1][0]).decode()
            pos_cap = bytes(pos_fields[1][0]).decode()
            wrong_audit, h1 = _audit_with_prev(node, 3, wrong_cap, 10, bytes(32))
            pos_audit, _ = _audit_with_prev(node, 20, pos_cap, 11, h1)
            self.replace_stage(node, "wrong_audit", wrong_audit)
            self.replace_stage(node, "wrong_pep_reply", (3).to_bytes(4, "big", signed=True) + bytes(4) + (10).to_bytes(8, "big") + wrong_audit)
            self.replace_stage(node, "positive_audit", pos_audit)
            self.replace_stage(node, "positive_pep_reply", (20).to_bytes(4, "big", signed=True) + bytes(4) + (10).to_bytes(8, "big") + pos_audit)

            # Update auth_issuance to bind proposal_id.
            o4 = (self.root / f"{node}/o4.bin").read_bytes()
            prop_id = f"proposal-{node}"
            self.replace_stage(node, "auth_issuance", json.dumps({
                "schema": "kargus.d08.test-d2-032.issuance.v1",
                "node_id": node,
                "proposal_id": prop_id,
                "o4_sha256": hashlib.sha256(o4).hexdigest(),
                "capability_frame_sha256": hashlib.sha256(pos_raw).hexdigest(),
                "issuer_key_id": pin["authority"]["key_id"],
            }, sort_keys=True).encode())

            # 1. Native receiver custody directory & assess stdout log
            obs_raw = (self.root / f"{node}/observation.bin").read_bytes()
            obs_env = json.loads(obs_raw)
            event_payload = base64.b64decode(obs_env["payload"])
            sig_bytes = base64.b64decode(obs_env["signatures"][0]["sig"])
            event_wire = d06_reconcile.encode_evidence_envelope(
                verifier.OBSERVATION_TYPE, event_payload, pin["observer"]["key_id"], sig_bytes,
            )
            msg = d06_reconcile.load_messages()["kargus.v1.ObservationEvent"]()
            msg.ParseFromString(event_payload)
            custody_dir = self.root / f"{node}/native/custody"
            custody_dir.mkdir(parents=True, exist_ok=True)
            # LocalV1Custody archives the original signed EvidenceObject wire bytes.
            arch_bytes, offsets = _local_archive_bytes(boot, [event_wire])
            (custody_dir / f"{boot}.archive").write_bytes(arch_bytes)
            ev_idx = _local_index_bytes(boot, [("local-v1-event-id", msg.event_id, 1)])
            sq_idx = _local_index_bytes(boot, [("local-v1-producer-sequence", "0" * 64, int(msg.kernel_sequence))])
            (custody_dir / f"{boot}.event-ids").write_bytes(ev_idx)
            (custody_dir / f"{boot}.sequences").write_bytes(sq_idx)
            assess_log = self.root / f"{node}/native/assess.log"
            b3 = d06_reconcile.blake3(event_wire).hex()
            assess_log.write_text(
                f"[D06_RECEIPT] event_id={msg.event_id} verified_signer_key_id={pin['observer']['key_id']} "
                f"body_blake3={b3} frame_bytes={len(event_wire)} outcome=admitted\n"
                f"[D08_CUSTODY] event_id={msg.event_id} custody_generation=1 "
                f"custody_offset={offsets[0][1]} frame_bytes={len(event_wire)}\n"
            )

            # 2. AUTH issuer-state snapshots (before / after_wrong / after_positive)
            target_key, fence_key, _, _, _ = verifier._extract_o5_target_keys(pos_raw)
            auth_before = self.root / f"{node}/native/auth-before"
            auth_wrong = self.root / f"{node}/native/auth-wrong"
            auth_pos = self.root / f"{node}/native/auth-pos"
            for d in (auth_before, auth_wrong, auth_pos):
                d.mkdir(parents=True, exist_ok=True)
                (d / "target-sequences.wal").write_bytes(_auth_wal_bytes([]))
            (auth_pos / "target-sequences.wal").write_bytes(_auth_wal_bytes([
                (b"KGSQRC01", target_key, 1),
                (b"KGSQRC01", fence_key, 1),
            ]))
            spent_hex = d06_reconcile.blake3(prop_id.encode()).hex()
            (auth_pos / f"live-approval-{spent_hex}.spent").write_bytes(b"")

            # 3. PEP durable replay + sealed audit WAL/head snapshots
            pep_before = self.root / f"{node}/native/pep-before"
            pep_wrong = self.root / f"{node}/native/pep-wrong"
            pep_pos = self.root / f"{node}/native/pep-pos"
            for d in (pep_before, pep_wrong, pep_pos):
                d.mkdir(parents=True, exist_ok=True)
                (d / "replay.wal").write_bytes(_pep_replay_wal_bytes([]))
            wal0, head0 = _audit_wal_and_head([])
            wal1, head1 = _audit_wal_and_head([wrong_audit])
            wal2, head2 = _audit_wal_and_head([wrong_audit, pos_audit])
            (pep_before / "audit.wal").write_bytes(wal0)
            (pep_before / "audit.head").write_bytes(head0)
            (pep_wrong / "audit.wal").write_bytes(wal1)
            (pep_wrong / "audit.head").write_bytes(head1)
            (pep_pos / "audit.wal").write_bytes(wal2)
            (pep_pos / "audit.head").write_bytes(head2)

            # 4. Continuous physical-effect readbacks
            cg_id = 1000 + idx
            trace = _trace_text([cg_id])
            state = {
                "cgroup_frozen": "0", "cgroup_events_frozen": 0,
                "owner_map_sha256": "1" * 64, "target_map_sha256": "2" * 64,
                "target_pid": 2000 + idx, "start_ticks": 500 + idx, "cgroup_id": cg_id,
            }
            for tag, start_ns in (("wrong", 1000), ("positive", 2000)):
                eff = verifier.capture_continuous_effect_readback(
                    node, begin_ns=start_ns, pre_sample_ns=start_ns + 10,
                    post_sample_ns=start_ns + 50, end_ns=start_ns + 100,
                    loss_checked_cpus=4, cgroup_ids=[cg_id], trace_text=trace,
                    pre_state=state, post_state=state,
                )
                (self.root / f"{node}/native/{tag}-continuous.json").write_text(json.dumps(eff, sort_keys=True))

            self.bundle["nodes"][node]["native_adapters"] = {
                "custody_dir": f"{node}/native/custody",
                "assess_log": f"{node}/native/assess.log",
                "auth_state_before": f"{node}/native/auth-before",
                "auth_state_after_wrong": f"{node}/native/auth-wrong",
                "auth_state_after_positive": f"{node}/native/auth-pos",
                "pep_state_before": f"{node}/native/pep-before",
                "pep_state_after_wrong": f"{node}/native/pep-wrong",
                "pep_state_after_positive": f"{node}/native/pep-pos",
                "wrong_continuous_effect": f"{node}/native/wrong-continuous.json",
                "positive_continuous_effect": f"{node}/native/positive-continuous.json",
            }


class TestD08TestD2032NativeAdapters(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.packet = NativeBundleFixture(self.root)
        self.pin = hashlib.sha256(self.packet.map_bytes).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_all_ten_nodes_native_capture_adapters_pass_host_verification(self):
        res = verifier.verify_native_capture_bundle(self.root, self.pin)
        self.assertEqual(res["status"], "HOST_NATIVE_CAPTURE_ADAPTERS_VERIFIED")
        self.assertEqual(res["acceptance"], "NOT_RUN")
        self.assertEqual(res["node_count"], 10)
        for node in verifier.NODES:
            row = res["nodes"][node]
            self.assertEqual(row["wrong_auth_delta"]["issuance_delta"], 0)
            self.assertEqual(row["positive_auth_delta"]["issuance_delta"], 1)
            self.assertEqual(row["wal_continuity"]["after_count"], 2)
            self.assertEqual(row["wrong_continuous_effect"]["frozen_transitions"], 0)
            self.assertEqual(row["positive_continuous_effect"]["frozen_transitions"], 0)

    def test_auth_issuer_delta_rejects_wrong_role_mutation_and_missing_spent_marker(self):
        auth_dir = self.root / "node-01/native/auth-wrong"
        pos_raw = (self.root / "node-01/positive_o5.bin").read_bytes()
        target_key, _, _, _, _ = verifier._extract_o5_target_keys(pos_raw)
        (auth_dir / "target-sequences.wal").write_bytes(_auth_wal_bytes([(b"KGSQRC01", target_key, 1)]))
        with self.assertRaisesRegex(verifier.EvidenceError, "non-AUTH"):
            verifier.verify_native_capture_bundle(self.root, self.pin)

        # Restore wrong dir, remove spent marker from positive dir -> must fail.
        (auth_dir / "target-sequences.wal").write_bytes(_auth_wal_bytes([]))
        for p in (self.root / "node-01/native/auth-pos").glob("live-approval-*.spent"):
            p.unlink()
        with self.assertRaisesRegex(verifier.EvidenceError, "spent marker"):
            verifier.verify_native_capture_bundle(self.root, self.pin)

    def test_receiver_custody_rejects_corrupt_archive_or_missing_receipt(self):
        boot = self.packet.trust["nodes"]["node-02"]["boot_id"]
        archive = self.root / f"node-02/native/custody/{boot}.archive"
        raw = bytearray(archive.read_bytes())
        raw[320 + 104] ^= 1  # Flip payload byte 0 inside committed KAEV record.
        archive.write_bytes(bytes(raw))
        with self.assertRaisesRegex(verifier.EvidenceError, "digest mismatch"):
            verifier.verify_native_capture_bundle(self.root, self.pin)

    def test_pep_replay_provenance_rejects_spent_nonce_or_wal_tamper(self):
        pos_raw = (self.root / "node-03/positive_o5.bin").read_bytes()
        target_key, _, pos_seq, pos_nonce, _ = verifier._extract_o5_target_keys(pos_raw)
        pep_pos = self.root / "node-03/native/pep-pos"
        (pep_pos / "replay.wal").write_bytes(_pep_replay_wal_bytes([(pos_seq, target_key, pos_nonce)]))
        with self.assertRaisesRegex(verifier.EvidenceError, "replay state changed"):
            verifier.verify_native_capture_bundle(self.root, self.pin)

        # Direct provenance check supports positive commit verification as well.
        before = verifier.capture_pep_replay_state(self.root / "node-03/native/pep-before", "node-03")
        after = verifier.capture_pep_replay_state(pep_pos, "node-03")
        committed = verifier.verify_pep_replay_provenance(
            before, after, node_id="node-03", target_key_hex=target_key,
            seq=pos_seq, nonce_uuid=pos_nonce, expect_committed=True,
        )
        self.assertEqual(committed["nonce_state"], "SPENT")

    def test_audit_wal_continuity_rejects_head_rollback_and_chain_break(self):
        pep_pos = self.root / "node-04/native/pep-pos"
        wrong_audit = (self.root / "node-04/wrong_audit.bin").read_bytes()
        wal1, head1 = _audit_wal_and_head([wrong_audit])
        (pep_pos / "audit.wal").write_bytes(wal1)
        (pep_pos / "audit.head").write_bytes(head1)
        with self.assertRaisesRegex(verifier.EvidenceError, "record count delta"):
            verifier.verify_native_capture_bundle(self.root, self.pin)

    def test_continuous_effect_rejects_freeze_transition_and_trace_loss(self):
        trace = _trace_text([1005], frozen_val=1)
        with self.assertRaisesRegex(verifier.EvidenceError, "freeze transition"):
            eff = verifier.capture_continuous_effect_readback(
                "node-05", begin_ns=100, pre_sample_ns=110, post_sample_ns=120, end_ns=130,
                loss_checked_cpus=4, cgroup_ids=[1005], trace_text=trace,
                pre_state={"cgroup_frozen": "0", "cgroup_events_frozen": 0, "owner_map_sha256": "1"*64, "target_map_sha256": "2"*64},
                post_state={"cgroup_frozen": "0", "cgroup_events_frozen": 0, "owner_map_sha256": "1"*64, "target_map_sha256": "2"*64},
            )
            verifier.verify_continuous_effect(eff, "node-05")

        lost_trace = "# tracer: nop\ncgroup_notify_populated: root=0 id=1005 level=2 path=/leaf val=1\n# entries-in-buffer/entries-written: 1/2\n"
        with self.assertRaisesRegex(verifier.EvidenceError, "lost events"):
            verifier.parse_cgroup_trace(lost_trace, [1005])

    def test_continuous_effect_binds_o5_anchor_stage_maps_and_missing_keys(self):
        # Mismatch between continuous effect map pin and positive_effect_before pin must fail.
        eff_path = self.root / "node-06/native/positive-continuous.json"
        orig = eff_path.read_text()
        obj = json.loads(orig)
        obj["pre_state"]["owner_map_sha256"] = "9" * 64
        obj["post_state"]["owner_map_sha256"] = "9" * 64
        eff_path.write_text(json.dumps(obj, sort_keys=True))
        with self.assertRaisesRegex(verifier.EvidenceError, "disagree with stage effect readback"):
            verifier.verify_native_capture_bundle(self.root, self.pin)

        # Target PID mismatch against positive_o5 anchor must fail.
        eff_path.write_text(orig)
        obj = json.loads(orig)
        obj["pre_state"]["target_pid"] = 999999
        obj["post_state"]["target_pid"] = 999999
        eff_path.write_text(json.dumps(obj, sort_keys=True))
        with self.assertRaisesRegex(verifier.EvidenceError, "target PID mismatch"):
            verifier.verify_native_capture_bundle(self.root, self.pin)

        # Missing native_adapters key must raise EvidenceError (never KeyError).
        eff_path.write_text(orig)
        del self.packet.bundle["nodes"]["node-06"]["native_adapters"]["positive_continuous_effect"]
        self.packet.save_bundle()
        with self.assertRaisesRegex(verifier.EvidenceError, "continuous effect readback"):
            verifier.verify_native_capture_bundle(self.root, self.pin)


if __name__ == "__main__":
    unittest.main()
