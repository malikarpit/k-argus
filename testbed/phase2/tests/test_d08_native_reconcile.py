# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Bounded adversarial fixtures for the independent D08 native packet verifier."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from testbed.phase2.guest import d06_reconcile, d08_native_reconcile as verifier  # noqa: E402


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _event(messages, event_id: str, sequence: int, expiry: int, pid: int = 4242):
    event = messages["kargus.v1.ObservationEvent"]()
    event.event_id = event_id
    event.syscall_type = 1
    event.kernel_sequence = sequence
    event.temporal.event_time_ns = 100
    event.temporal.observe_time_ns = 200
    event.temporal.receive_time_ns = 300
    event.temporal.process_time_ns = 400
    event.temporal.validity_time_ns = expiry
    event.temporal.clock_dispersion_ns = 1
    event.exec.anchor.host_boot_uuid = "11111111-2222-4333-8444-555555555555"
    event.exec.anchor.cgroup_uuid = "77"
    event.exec.anchor.pidfd_birth_nsec = 123456
    event.exec.anchor.host_pid = pid
    event.exec.anchor.mnt_ns_id = 99
    event.exec.binary_path = "/usr/bin/true"
    event.exec.argv.append("/usr/bin/true")
    event.exec.uid = 1000
    event.exec.gid = 1000
    return event


def _signed(event, key: ed25519.Ed25519PrivateKey, key_id: str) -> bytes:
    payload = event.SerializeToString(deterministic=True)
    pae = d06_reconcile.dsse_pae(verifier.PAYLOAD_TYPE.encode(), payload)
    signature = key.sign(pae)
    key.public_key().verify(signature, pae)
    return d06_reconcile.encode_evidence_envelope(verifier.PAYLOAD_TYPE, payload, key_id, signature)


def _custody_record(raw: bytes, generation: int, record_start: int) -> tuple[bytes, int]:
    total = (verifier.ARCHIVE_HEADER_SIZE + len(raw) + 7) & ~7
    header = bytearray(verifier.ARCHIVE_HEADER_SIZE)
    header[:4] = b"KAEV"
    struct.pack_into("<H", header, 4, 1)
    struct.pack_into("<H", header, 6, 2)
    struct.pack_into("<Q", header, 8, total)
    struct.pack_into("<Q", header, 16, generation)
    struct.pack_into("<I", header, 24, len(raw))
    struct.pack_into("<I", header, 28, 0)
    struct.pack_into("<Q", header, 32, 500_000_000 + generation)
    header[40:72] = d06_reconcile.blake3(raw)
    header[72:104] = d06_reconcile.blake3(bytes(header[:72]))
    payload_offset = record_start + verifier.ARCHIVE_HEADER_SIZE
    return bytes(header) + raw + bytes(total - len(header) - len(raw)), payload_offset


def _snapshot(replay: bytes, archive: bytes, event_map: bytes, sequence_map: bytes):
    return [
        _sha(replay),
        [["11111111-2222-4333-8444-555555555555.archive", _sha(archive)]],
        [["observation.sock.evidence.v1.event-ids", _sha(event_map)],
         ["observation.sock.evidence.v1.sequences", _sha(sequence_map)]],
    ]


def _superblock(sequence: int, count: int, used: int, *, pending: bool = False) -> bytes:
    capacity = verifier.MAX_ARCHIVE_TOTAL
    ring_bytes = capacity - verifier.ARCHIVE_DATA_START
    out = bytearray(160)
    out[:8] = b"KARGEV01"
    struct.pack_into("<Q", out, 8, sequence)
    struct.pack_into("<Q", out, 16, capacity)
    struct.pack_into("<Q", out, 24, ring_bytes)
    struct.pack_into("<I", out, 32, 65_536)
    struct.pack_into("<I", out, 36, count)
    struct.pack_into("<Q", out, 40, 0)
    struct.pack_into("<Q", out, 48, used)
    struct.pack_into("<Q", out, 56, used)
    struct.pack_into("<Q", out, 64, count + (2 if pending else 1))
    struct.pack_into("<Q", out, 72, 900_000_000)
    struct.pack_into("<Q", out, 80, 0)
    struct.pack_into("<Q", out, 88, count + 1 if pending else 0)
    struct.pack_into("<Q", out, 96, used if pending else 0)
    struct.pack_into("<Q", out, 104, 1 if pending else 0)
    struct.pack_into("<Q", out, 112, 0)
    out[120:152] = d06_reconcile.blake3(bytes(out[:120]))
    return bytes(out)


def _archive_bytes(records: list[bytes], *, pending: bool = False,
                   committed_count: int | None = None) -> bytes:
    count = len(records) if committed_count is None else committed_count
    used = sum(len(record) for record in records[:count])
    newest = _superblock(2 * count + 2, count, used, pending=pending)
    previous = _superblock(2 * count + 1, count, used)
    return newest + previous + b"".join(records)


def _make_packet(packet: Path, *, foreign_boot: bool = False) -> None:
    packet.mkdir(mode=0o700)
    messages = d06_reconcile.load_messages(ROOT)
    old_key = ed25519.Ed25519PrivateKey.generate()
    new_key = ed25519.Ed25519PrivateKey.generate()
    authority_key = ed25519.Ed25519PrivateKey.generate()
    old_public = old_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                   serialization.PublicFormat.Raw)
    new_public = new_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                   serialization.PublicFormat.Raw)
    authority_public = authority_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                               serialization.PublicFormat.Raw)
    old_id = d06_reconcile.blake3(old_public)[:16].hex()
    new_id = d06_reconcile.blake3(new_public)[:16].hex()
    (packet / "observation.pub").write_bytes(new_public)
    (packet / "observation-rotation-2.pub").write_bytes(new_public)
    (packet / "historical-observation-1.pub").write_bytes(old_public)
    (packet / "authority.pub").write_bytes(authority_public)
    binary = packet / "assessor.bin"
    binary.write_bytes(b"fixture assessor image bytes")

    event1_id = f"ev1-{old_id}-1-ev-1-4242"
    event1 = _event(messages, event1_id, 1, 50_000_000_000)
    if foreign_boot:
        event1.exec.anchor.host_boot_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    frame1 = _signed(event1, old_key, old_id)
    expiring_id = "synthetic-expiring-012345"
    expiring_event = _event(messages, expiring_id, 2, 1_500_000_000)
    expiring_frame = _signed(expiring_event, old_key, old_id)
    control1 = _event(messages, "synthetic-control-expired-replay", 3, 50_000_000_000)
    control1_frame = _signed(control1, old_key, old_id)
    resigned = _event(messages, expiring_id, 4, 60_000_000_000)
    resigned_frame = _signed(resigned, old_key, old_id)
    control2 = _event(messages, "synthetic-control-resigned-expired", 5, 50_000_000_000)
    control2_frame = _signed(control2, old_key, old_id)
    epoch2_id = f"ev1-{old_id}-2-ev-1-4242"
    epoch2 = _event(messages, epoch2_id, 1, 50_000_000_000)
    epoch2_frame = _signed(epoch2, old_key, old_id)
    old_epoch_changed = _event(messages, event1_id, 999, 50_000_000_000)
    old_epoch_changed_frame = _signed(old_epoch_changed, old_key, old_id)
    control3 = _event(messages, "synthetic-control-old-epoch", 6, 50_000_000_000)
    control3_frame = _signed(control3, old_key, old_id)
    current = _event(messages, "synthetic-control-new-enrollment", 1, 50_000_000_000)
    current_frame = _signed(current, new_key, new_id)

    accepted_frames = [frame1, expiring_frame, control1_frame, control2_frame,
                       epoch2_frame, control3_frame, current_frame]
    accepted_events = [event1, expiring_event, control1, control2,
                       epoch2, control3, current]
    archived_records = []
    offsets = []
    archive = bytes(verifier.ARCHIVE_DATA_START)
    for generation, frame in enumerate(accepted_frames, 1):
        record_start = len(archive)
        record, offset = _custody_record(frame, generation, record_start)
        offsets.append((offset, generation, len(frame)))
        archived_records.append(record)
        archive += record
    archive_dir = packet / "observation.sock.evidence.v1"
    archive_dir.mkdir(mode=0o700)
    archive_path = archive_dir / "11111111-2222-4333-8444-555555555555.archive"
    archive = _archive_bytes(archived_records)
    archive_path.write_bytes(archive)

    # Save an append-only pre-rotation archive copy and its hash manifest.
    history = packet / "historical-custody-before-key-rotation"
    history.mkdir(mode=0o700)
    historical_archive = _archive_bytes(archived_records[:-1])
    (history / archive_path.name).write_bytes(historical_archive)
    (history / "sha256.json").write_text(json.dumps({archive_path.name: _sha(historical_archive)}, sort_keys=True))

    logs = {1: [], 2: [], 3: [], 4: []}
    for event, frame, (offset, generation, length) in zip(accepted_events, accepted_frames, offsets):
        key_id = old_id if event is not current else new_id
        receipt = (f"[D06_RECEIPT] event_id={event.event_id} verified_signer_key_id={key_id} "
                   f"body_blake3={d06_reconcile.blake3(frame).hex()} frame_bytes={len(frame)} outcome=admitted")
        custody = (f"[D08_CUSTODY] event_id={event.event_id} custody_generation={generation} "
                   f"custody_offset={offset} frame_bytes={length}")
        daemon_no = 4 if event is current else (3 if event in (epoch2, control3) else 2)
        logs[daemon_no].extend([receipt, custody])
    for daemon_no, lines in logs.items():
        (packet / f"daemon-{daemon_no}.log").write_text("\n".join(lines) + ("\n" if lines else ""))
        witness = {"pid": 8000 + daemon_no, "Uid": "1000 1000 1000 1000",
                   "Gid": "1000 1000 1000 1000", "CapEff": "0000000000000000",
                   "CapPrm": "0000000000000000", "allowed_client_uid": 1000,
                   "binary_sha256": _sha(binary.read_bytes()),
                   "boot_id": "11111111-2222-4333-8444-555555555555",
                   "boottime_ns": 100 + daemon_no}
        (packet / f"daemon-{daemon_no}-witness.json").write_text(json.dumps(witness))

    # State snapshots use the real test harness shape: replay file hash, all
    # archive file hashes, then the two supplemental replay-map hashes.
    replay, event_map, sequence_map = b"replay-0", b"event-map-0", b"sequence-map-0"
    archive_records_prefix = []
    archive_prefix = _archive_bytes(archive_records_prefix)
    current_state = _snapshot(replay, archive_prefix, event_map, sequence_map)
    accepted_idx = 0
    attempt_specs = [
        (b"synthetic-unauthorized-client", None, 1, None),
        (frame1, "accept", 2, 1_000_000_000),
        (expiring_frame, "accept", 2, 1_100_000_000),
        (expiring_frame, verifier.ACK_NACK, 2, 2_000_000_000),
        (control1_frame, "accept", 2, 2_100_000_000),
        (resigned_frame, verifier.ACK_NACK, 2, 2_200_000_000),
        (control2_frame, "accept", 2, 2_300_000_000),
        (epoch2_frame, "accept", 3, 2_400_000_000),
        (old_epoch_changed_frame, verifier.ACK_NACK, 3, 2_500_000_000),
        (control3_frame, "accept", 3, 2_600_000_000),
        (frame1, verifier.ACK_NACK, 4, 2_700_000_000),
        (current_frame, "accept", 4, 2_800_000_000),
    ]
    attempt_lines = []
    for index, (frame, outcome, daemon_no, boottime) in enumerate(attempt_specs, 1):
        wire = struct.pack(">I", len(frame)) + frame
        wire_name = f"attempt-{index:03d}.wire"
        (packet / wire_name).write_bytes(wire)
        before = current_state
        expected = "00000000" if outcome == "accept" else outcome
        if outcome == "accept":
            accepted_idx += 1
            replay, event_map, sequence_map = (f"replay-{accepted_idx}".encode(),
                                                f"event-map-{accepted_idx}".encode(),
                                                f"sequence-map-{accepted_idx}".encode())
            archive_records_prefix.append(archived_records[accepted_idx - 1])
            archive_prefix = _archive_bytes(archive_records_prefix)
            current_state = _snapshot(replay, archive_prefix, event_map, sequence_map)
        after = current_state
        attempt_lines.append({
            "attempt": index, "boottime_ns": boottime or 900_000_000,
            "expected_ack_hex": expected, "observed_ack_hex": expected,
            "envelope_sha256": _sha(frame), "wire_sha256": _sha(wire),
            "wire_file": wire_name, "daemon_log": f"daemon-{daemon_no}.log",
            "state_before": before, "state_after": after,
        })
    (packet / "attempts.jsonl").write_text("\n".join(json.dumps(row, sort_keys=True)
                                                           for row in attempt_lines) + "\n")
    (packet / "observation.sock.replay").write_bytes(replay)
    (packet / "observation.sock.evidence.v1.event-ids").write_bytes(event_map)
    (packet / "observation.sock.evidence.v1.sequences").write_bytes(sequence_map)
    (packet / "result.json").write_text(json.dumps({
        "schema": "kargus.local-v1-daemon-regression.v1", "status": "PASS",
        "binary": str(binary), "host_platform": "linux", "attempt_count": len(attempt_specs),
        "accepted_synthetic_event_ids": [event.event_id for event in accepted_events],
        "error": None, "evidence_dir": str(packet.resolve()),
    }, sort_keys=True))


class NativePacketVerifierTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="d08-native-test-")
        self.packet = Path(self.temporary.name) / "packet"
        _make_packet(self.packet)

    def tearDown(self):
        self.temporary.cleanup()

    def test_valid_fixture_reports_packet_consistency_without_runtime_claim(self):
        report = verifier.reconcile(self.packet)
        self.assertEqual(report["status"], "PASS_PACKET_RECONCILIATION")
        self.assertNotIn("evidence_level", report)
        self.assertFalse(report["packet_origin_authenticated"])
        self.assertIn("live C++ daemon origin", report["not_claimed"])
        self.assertIn("read-only mechanical consistency", report["scope"])
        self.assertEqual(report["counts"]["distinct_daemon_processes"], 4)
        self.assertGreaterEqual(report["counts"]["expired_exact_replay_refusals"], 1)
        self.assertGreaterEqual(report["counts"]["later_expiry_same_id_refusals"], 1)

    def _attempts(self):
        path = self.packet / "attempts.jsonl"
        return path, [json.loads(line) for line in path.read_text().splitlines()]

    def _write_attempts(self, path, rows):
        path.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n")

    def test_rejects_altered_wire_hash(self):
        wire = self.packet / "attempt-002.wire"
        data = bytearray(wire.read_bytes())
        data[-1] ^= 1
        wire.write_bytes(data)
        with self.assertRaisesRegex(verifier.D08NativeError, "wire is missing|wire hash"):
            verifier.reconcile(self.packet)

    def test_rejects_forged_ack_even_when_wire_is_unchanged(self):
        path, rows = self._attempts()
        rows[1]["observed_ack_hex"] = verifier.ACK_NACK
        self._write_attempts(path, rows)
        with self.assertRaisesRegex(verifier.D08NativeError, "observed ACK"):
            verifier.reconcile(self.packet)

    def test_rejects_forged_d06_receipt_digest(self):
        path = self.packet / "daemon-2.log"
        text = path.read_text()
        line = next(line for line in text.splitlines() if line.startswith("[D06_RECEIPT]"))
        parts = line.split("body_blake3=", 1)
        suffix = parts[1].split(" ", 1)[1]
        path.write_text(text.replace(line, parts[0] + "body_blake3=" + "f" * 64 + " " + suffix, 1))
        with self.assertRaisesRegex(verifier.D08NativeError, "receipt fields"):
            verifier.reconcile(self.packet)

    def test_rejects_bad_custody_archive_offset(self):
        path = self.packet / "daemon-2.log"
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            if line.startswith("[D08_CUSTODY]"):
                fields = line.split("custody_offset=", 1)
                offset, tail = fields[1].split(" ", 1)
                lines[index] = fields[0] + f"custody_offset={int(offset) + 1} " + tail
                break
        path.write_text("\n".join(lines) + "\n")
        with self.assertRaisesRegex(verifier.D08NativeError, "archive window|receipt fields"):
            verifier.reconcile(self.packet)

    def test_rejects_missing_permanent_map_snapshot(self):
        path, rows = self._attempts()
        rows[1]["state_before"][2].pop()
        self._write_attempts(path, rows)
        with self.assertRaisesRegex(verifier.D08NativeError, "permanent replay map"):
            verifier.reconcile(self.packet)

    def _exported_packet(self):
        exported = Path(self.temporary.name) / "exported-copy"
        shutil.copytree(self.packet, exported)
        return exported

    def _recorded_packet_path(self):
        result = json.loads((self.packet / "result.json").read_text())
        return Path(result["evidence_dir"])

    def test_reconciles_export_copy_with_explicit_original_and_artifact(self):
        exported = self._exported_packet()
        report = verifier.reconcile(exported, original_packet_path=self._recorded_packet_path(),
                                    assessor_artifact=exported / "assessor.bin")
        self.assertTrue(report["relocated_copy"])
        self.assertEqual(report["recorded_evidence_dir"], str(self._recorded_packet_path()))
        self.assertEqual(report["verified_packet_dir"], str(exported.resolve()))
        self.assertEqual(report["assessor_artifact_sha256"], report["binary_sha256"])

    def test_rejects_export_without_explicit_relocation_arguments(self):
        exported = self._exported_packet()
        with self.assertRaisesRegex(verifier.D08NativeError, "requires explicit --original-packet-path"):
            verifier.reconcile(exported)

    def test_rejects_wrong_recorded_original_packet_path(self):
        exported = self._exported_packet()
        with self.assertRaisesRegex(verifier.D08NativeError, "does not equal the original path"):
            verifier.reconcile(exported, original_packet_path=Path(self.temporary.name) / "wrong-origin",
                               assessor_artifact=exported / "assessor.bin")

    def test_rejects_mismatched_explicit_assessor_artifact(self):
        exported = self._exported_packet()
        mismatch = Path(self.temporary.name) / "different-assessor.bin"
        mismatch.write_bytes(b"a different executable artifact")
        with self.assertRaisesRegex(verifier.D08NativeError, "binary hash differs"):
            verifier.reconcile(exported, original_packet_path=self._recorded_packet_path(),
                               assessor_artifact=mismatch)

    def test_rejects_signed_accepted_event_with_foreign_boot_anchor(self):
        foreign_packet = Path(self.temporary.name) / "foreign-boot-packet"
        _make_packet(foreign_packet, foreign_boot=True)
        with self.assertRaisesRegex(verifier.D08NativeError, "boot anchor differs"):
            verifier.reconcile(foreign_packet)

    def test_rejects_unexplained_inter_attempt_state_jump(self):
        path, rows = self._attempts()
        rows[2]["state_before"] = rows[0]["state_after"]
        self._write_attempts(path, rows)
        with self.assertRaisesRegex(verifier.D08NativeError, "does not chain"):
            verifier.reconcile(self.packet)

    def _rewrite_selected_superblock(self, **updates):
        archive = self.packet / "observation.sock.evidence.v1/11111111-2222-4333-8444-555555555555.archive"
        data = bytearray(archive.read_bytes())
        first_seq = struct.unpack_from("<Q", data, 8)[0]
        second_seq = struct.unpack_from("<Q", data, 168)[0]
        offset = 0 if first_seq > second_seq else 160
        fields = {"count": (36, "<I"), "tail": (48, "<Q"), "used": (56, "<Q"),
                  "next_generation": (64, "<Q"), "pending_generation": (88, "<Q"),
                  "pending_frame": (96, "<Q"), "has_pending": (104, "<Q"),
                  "reclaimed_generation": (112, "<Q")}
        for name, value in updates.items():
            field_offset, fmt = fields[name]
            struct.pack_into(fmt, data, offset + field_offset, value)
        data[offset + 120:offset + 152] = d06_reconcile.blake3(bytes(data[offset:offset + 120]))
        archive.write_bytes(data)

    def test_rejects_corrupt_superblock_checksum(self):
        archive = self.packet / "observation.sock.evidence.v1/11111111-2222-4333-8444-555555555555.archive"
        data = bytearray(archive.read_bytes())
        data[12] ^= 1
        archive.write_bytes(data)
        with self.assertRaisesRegex(verifier.D08NativeError, "corrupt EvidenceArchive superblock"):
            verifier.reconcile(self.packet)

    def test_rejects_pending_selected_superblock(self):
        archive = self.packet / "observation.sock.evidence.v1/11111111-2222-4333-8444-555555555555.archive"
        data = archive.read_bytes()
        count = struct.unpack_from("<I", data, 36)[0]
        used = struct.unpack_from("<Q", data, 56)[0]
        self._rewrite_selected_superblock(next_generation=count + 2,
                                          pending_generation=count + 1,
                                          pending_frame=used, has_pending=1)
        with self.assertRaisesRegex(verifier.D08NativeError, "selected superblock has pending"):
            verifier.reconcile(self.packet)

    def test_rejects_archive_tail_outside_shortened_committed_window(self):
        archive = self.packet / "observation.sock.evidence.v1/11111111-2222-4333-8444-555555555555.archive"
        data = archive.read_bytes()
        count = struct.unpack_from("<I", data, 36)[0]
        used = struct.unpack_from("<Q", data, 56)[0]
        # Fixture records are parsed from their generation headers, so derive
        # prior committed used bytes without trusting the final superblock.
        record_lengths = []
        cursor = verifier.ARCHIVE_DATA_START
        while cursor < verifier.ARCHIVE_DATA_START + used:
            total = struct.unpack_from("<Q", data, cursor + 8)[0]
            record_lengths.append(total)
            cursor += total
        prior_used = used - record_lengths[-1]
        self._rewrite_selected_superblock(count=count - 1, tail=prior_used,
                                          used=prior_used, next_generation=count)
        with self.assertRaisesRegex(verifier.D08NativeError, "tail outside"):
            verifier.reconcile(self.packet)

    def test_rejects_excessive_total_packet_entries(self):
        for index in range(verifier.MAX_PACKET_ENTRIES + 1):
            (self.packet / f"extra-{index:04d}").write_bytes(b"")
        with self.assertRaisesRegex(verifier.D08NativeError, "entry-count bound"):
            verifier.reconcile(self.packet)

    def test_refuses_symlinked_wire_input(self):
        source = Path(self.temporary.name) / "outside-wire"
        source.write_bytes((self.packet / "attempt-002.wire").read_bytes())
        target = self.packet / "attempt-002.wire"
        target.unlink()
        target.symlink_to(source)
        with self.assertRaisesRegex(verifier.D08NativeError, "symlink"):
            verifier.reconcile(self.packet)


if __name__ == "__main__":
    unittest.main()
