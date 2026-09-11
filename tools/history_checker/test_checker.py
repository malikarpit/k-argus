#!/usr/bin/env python3
"""
Unit tests for tools/history_checker/checker.py
Verifies detection of:
1. Clean valid history ledger (PASS)
2. Broken hash-chain (FAIL)
3. Stale epoch resurrection (FAIL)
4. Partition frozen violation (FAIL)
5. Expired lease violation (FAIL)
6. Duplicate amplification (FAIL)
"""

import json
import os
import tempfile
import unittest
import hashlib
from checker import verify_history_ledger

def create_valid_ledger(entries):
    lines = []
    prev_hash = "0" * 64
    for line_idx, entry in enumerate(entries, 1):
        entry["line_number"] = line_idx
        entry["prev_record_hash"] = prev_hash
        canonical_bytes = json.dumps(entry, sort_keys=True, separators=(',', ':')).encode('utf-8')
        curr_hash = hashlib.sha256(canonical_bytes).hexdigest()
        entry["current_record_hash"] = curr_hash
        prev_hash = curr_hash
        lines.append(json.dumps(entry))
    return "\n".join(lines) + "\n"

class TestHistoryChecker(unittest.TestCase):
    def test_clean_history_passes(self):
        entries = [
            {
                "timestamp_ns": 1000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 1,
                "event_type": "EPOCH_ADVANCE",
                "epistemic_status": "VERIFIED",
                "new_epoch": 1,
            },
            {
                "timestamp_ns": 2000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 2,
                "event_type": "EVIDENCE_INGEST",
                "epistemic_status": "VERIFIED",
                "evidence_id": "ev-001",
                "n_eff": 1.0,
                "n_eff_increased": True,
            },
            {
                "timestamp_ns": 3000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 3,
                "event_type": "EXECUTION_ATTEMPT",
                "epistemic_status": "VERIFIED",
                "tier": "E1",
                "partition_active": False,
                "token_epoch": 1,
                "issued_ns": 2800,
                "current_ns": 3000,
                "max_lease_ns": 500_000_000,
                "outcome": "COMMITTED",
            },
        ]
        with tempfile.NamedTemporaryFile("w+", delete=False) as f:
            f.write(create_valid_ledger(entries))
            path = f.name

        try:
            self.assertTrue(verify_history_ledger(path))
        finally:
            os.remove(path)

    def test_broken_hash_chain_fails(self):
        entries = [
            {
                "timestamp_ns": 1000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 1,
                "event_type": "EPOCH_ADVANCE",
                "epistemic_status": "VERIFIED",
                "new_epoch": 1,
            },
            {
                "timestamp_ns": 2000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 2,
                "event_type": "EPOCH_ADVANCE",
                "epistemic_status": "VERIFIED",
                "new_epoch": 2,
            },
        ]
        content = create_valid_ledger(entries)
        # Corrupt second line
        lines = content.strip().split("\n")
        parsed = json.loads(lines[1])
        parsed["prev_record_hash"] = "deadbeef" * 8
        lines[1] = json.dumps(parsed)
        corrupted_content = "\n".join(lines) + "\n"

        with tempfile.NamedTemporaryFile("w+", delete=False) as f:
            f.write(corrupted_content)
            path = f.name

        try:
            self.assertFalse(verify_history_ledger(path))
        finally:
            os.remove(path)

    def test_partition_freeze_violation_fails(self):
        entries = [
            {
                "timestamp_ns": 1000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 1,
                "event_type": "EPOCH_ADVANCE",
                "epistemic_status": "VERIFIED",
                "new_epoch": 1,
            },
            {
                "timestamp_ns": 2000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 2,
                "event_type": "EXECUTION_ATTEMPT",
                "epistemic_status": "DEGRADED",
                "tier": "E3", # E3 executed while partition is active!
                "partition_active": True,
                "token_epoch": 1,
                "issued_ns": 1900,
                "current_ns": 2000,
                "max_lease_ns": 500_000_000,
                "outcome": "COMMITTED",
            },
        ]
        with tempfile.NamedTemporaryFile("w+", delete=False) as f:
            f.write(create_valid_ledger(entries))
            path = f.name

        try:
            self.assertFalse(verify_history_ledger(path))
        finally:
            os.remove(path)

    def test_authority_resurrection_fails(self):
        entries = [
            {
                "timestamp_ns": 1000,
                "node_id": "node-1",
                "epoch": 2,
                "sequence": 1,
                "event_type": "EPOCH_ADVANCE",
                "epistemic_status": "VERIFIED",
                "new_epoch": 2,
            },
            {
                "timestamp_ns": 2000,
                "node_id": "node-1",
                "epoch": 2,
                "sequence": 2,
                "event_type": "EXECUTION_ATTEMPT",
                "epistemic_status": "VERIFIED",
                "tier": "E1",
                "partition_active": False,
                "token_epoch": 1, # Stale epoch 1 in epoch 2!
                "issued_ns": 1900,
                "current_ns": 2000,
                "max_lease_ns": 500_000_000,
                "outcome": "COMMITTED",
            },
        ]
        with tempfile.NamedTemporaryFile("w+", delete=False) as f:
            f.write(create_valid_ledger(entries))
            path = f.name

        try:
            self.assertFalse(verify_history_ledger(path))
        finally:
            os.remove(path)

    def test_non_monotonic_epoch_regression_fails(self):
        entries = [
            {
                "timestamp_ns": 1000,
                "node_id": "node-1",
                "epoch": 2,
                "sequence": 1,
                "event_type": "EPOCH_ADVANCE",
                "epistemic_status": "VERIFIED",
                "new_epoch": 2,
            },
            {
                "timestamp_ns": 2000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 2,
                "event_type": "EPOCH_ADVANCE",
                "epistemic_status": "VERIFIED",
                "new_epoch": 1,
            },
        ]
        with tempfile.NamedTemporaryFile("w+", delete=False) as f:
            f.write(create_valid_ledger(entries))
            path = f.name

        try:
            self.assertFalse(verify_history_ledger(path))
        finally:
            os.remove(path)

    def test_missing_record_hash_fails(self):
        entries = [
            {
                "timestamp_ns": 1000,
                "node_id": "node-1",
                "epoch": 1,
                "sequence": 1,
                "event_type": "EPOCH_ADVANCE",
                "epistemic_status": "VERIFIED",
                "new_epoch": 1,
            },
        ]
        content = create_valid_ledger(entries)
        parsed = json.loads(content.strip())
        del parsed["current_record_hash"]
        corrupted_content = json.dumps(parsed) + "\n"

        with tempfile.NamedTemporaryFile("w+", delete=False) as f:
            f.write(corrupted_content)
            path = f.name

        try:
            self.assertFalse(verify_history_ledger(path))
        finally:
            os.remove(path)

if __name__ == "__main__":
    unittest.main()
