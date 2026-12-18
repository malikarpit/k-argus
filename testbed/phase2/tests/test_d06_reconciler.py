# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D06/M1 Multi-Modal Observation Reconciler.
"""

import unittest
try:
    from testbed.phase2.guest.d06_reconciler import (
        MODALITY_EXEC,
        MODALITY_FILE,
        MODALITY_SOCKET,
        MODALITY_MMAP,
        MODALITY_LIFECYCLE,
        TemporalCoordinate,
        ProcessAnchor,
        parse_receiver_receipt_line,
        reconcile_observation_streams,
    )
except ModuleNotFoundError:
    from d06_reconciler import (
        MODALITY_EXEC,
        MODALITY_FILE,
        MODALITY_SOCKET,
        MODALITY_MMAP,
        MODALITY_LIFECYCLE,
        TemporalCoordinate,
        ProcessAnchor,
        parse_receiver_receipt_line,
        reconcile_observation_streams,
    )


class TestD06Reconciler(unittest.TestCase):
    def setUp(self):
        self.valid_anchor = {
            "boot_id": "c0ffee00-1234-5678-9abc-def012345678",
            "cgroup_id": 4096,
            "pid": 1234,
            "birth_time": 100_000,
            "uid": 1001,
        }
        self.valid_temporal = {
            "t_e": 1_000_000,
            "t_o": 1_001_000,
            "t_r": 1_005_000,
            "t_p": 1_009_000,
            "t_v": 20_000_000,
        }

    def test_parse_receiver_receipt_line(self):
        line = "[D06_RECEIPT] event_id=EV_001 verified_signer_key_id=KEY_01 body_blake3=0123456789abcdef frame_bytes=128 outcome=admitted\n"
        parsed = parse_receiver_receipt_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["event_id"], "EV_001")
        self.assertEqual(parsed["signer_key_id"], "KEY_01")
        self.assertEqual(parsed["body_blake3"], "0123456789abcdef")
        self.assertEqual(parsed["frame_bytes"], "128")
        self.assertEqual(parsed["outcome"], "admitted")

    def test_parse_receiver_receipt_line_invalid(self):
        line = "INFO: random log line with no receipt\n"
        self.assertIsNone(parse_receiver_receipt_line(line))

    def test_temporal_coordinate_monotonic_validation(self):
        valid = TemporalCoordinate(100, 200, 300, 400, 10_000)
        self.assertTrue(valid.validate())

        # Disordered t_e > t_o
        invalid_order = TemporalCoordinate(250, 200, 300, 400, 10_000)
        self.assertFalse(invalid_order.validate())

        # Exceeds max latency budget (10ms)
        exceeds_budget = TemporalCoordinate(100, 200, 300, 20_000_100, 30_000_000)
        self.assertFalse(exceeds_budget.validate(max_latency_ns=10_000_000))

    def test_process_anchor_validation(self):
        anchor = ProcessAnchor("12345678-1234-1234-1234-123456789012", 100, 50, 10, 0)
        self.assertTrue(anchor.validate())

        # Invalid cgroup_id
        invalid_cgroup = ProcessAnchor("12345678-1234-1234-1234-123456789012", 0, 50, 10, 0)
        self.assertFalse(invalid_cgroup.validate())

        # Invalid pid
        invalid_pid = ProcessAnchor("12345678-1234-1234-1234-123456789012", 100, 0, 10, 0)
        self.assertFalse(invalid_pid.validate())

    def test_reconcile_all_modalities_success(self):
        producer_events = [
            {
                "event_id": f"EV_00{i}",
                "modality": modality,
                "temporal": self.valid_temporal,
                "anchor": self.valid_anchor,
                "payload_blake3": f"digest_{i}",
                "admitted": True,
            }
            for i, modality in enumerate([
                MODALITY_EXEC,
                MODALITY_FILE,
                MODALITY_SOCKET,
                MODALITY_MMAP,
                MODALITY_LIFECYCLE,
            ], start=1)
        ]
        receiver_lines = [
            f"[D06_RECEIPT] event_id=EV_00{i} verified_signer_key_id=KEY_OBS_01 body_blake3=digest_{i} frame_bytes=200 outcome=admitted\n"
            for i in range(1, 6)
        ]

        summary = reconcile_observation_streams(producer_events, receiver_lines)
        self.assertEqual(summary.status, "PASS")
        self.assertEqual(summary.total_producer_events, 5)
        self.assertEqual(summary.total_admitted_receipts, 5)
        self.assertEqual(summary.total_reconciled, 5)
        self.assertEqual(summary.total_temporal_violations, 0)
        self.assertEqual(summary.total_anchor_mismatches, 0)
        self.assertEqual(summary.total_rejected_signatures, 0)
        for m in [MODALITY_EXEC, MODALITY_FILE, MODALITY_SOCKET, MODALITY_MMAP, MODALITY_LIFECYCLE]:
            self.assertEqual(summary.modality_counts[m], 1)

    def test_reconcile_digest_mismatch_fails(self):
        producer_events = [
            {
                "event_id": "EV_001",
                "modality": MODALITY_EXEC,
                "temporal": self.valid_temporal,
                "anchor": self.valid_anchor,
                "payload_blake3": "expected_digest",
                "admitted": True,
            }
        ]
        receiver_lines = [
            "[D06_RECEIPT] event_id=EV_001 verified_signer_key_id=KEY_OBS_01 body_blake3=tampered_digest frame_bytes=200 outcome=admitted\n"
        ]
        summary = reconcile_observation_streams(producer_events, receiver_lines)
        self.assertEqual(summary.status, "FAIL")
        self.assertEqual(summary.total_rejected_signatures, 1)


if __name__ == "__main__":
    unittest.main()

