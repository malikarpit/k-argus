from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import records
from records import FORBIDDEN_FIELDS, RunStore, redact


class RecordsTest(unittest.TestCase):
    def test_redaction_before_persistence_and_freshness(self):
        with tempfile.TemporaryDirectory() as d:
            store = RunStore(Path(d), "source-a")
            rid = store.create("canary")
            store.append(
                rid,
                {
                    "private_key": "sensitive-value",
                    "message": "Bearer hidden-value",
                    "signing_key": "signing-key-val",
                    "bearer_token": "bearer-token-val",
                    "session_nonce": "session-nonce-val",
                    "raw_manifest_sha256": "raw-manifest-val",
                },
            )
            text = (Path(d) / "runs" / rid / "run.json").read_text()
            for secret in ("sensitive-value", "hidden-value", "signing-key-val", "bearer-token-val", "session-nonce-val", "raw-manifest-val"):
                self.assertNotIn(secret, text)
            restored = RunStore(Path(d), "source-b").snapshot(rid)
            self.assertTrue(restored["stale"])
            self.assertEqual(restored["status"], "INTERRUPTED")

    def test_forbidden_fields_redacted_uniformly(self):
        payload = {field: f"val-{field}" for field in FORBIDDEN_FIELDS}
        cleaned = redact(payload)
        for field in FORBIDDEN_FIELDS:
            self.assertEqual(cleaned[field], "[redacted]")

    def test_cursor_and_provenance_are_not_inferred(self):
        with tempfile.TemporaryDirectory() as d:
            s = RunStore(Path(d), "a")
            rid = s.create("incident")
            a = s.append(rid, {"kind": "BRIDGED", "stage": "basis"})
            b = s.append(rid, {"kind": "LIVE", "stage": "effect"})
            self.assertEqual(s.events_after(a["id"]), ([b], False))
            self.assertTrue(s.events_after("old:1")[1])
            self.assertEqual(s.snapshot(rid)["events"][0]["kind"], "BRIDGED")
            with self.assertRaises(ValueError):
                s.append(rid, {"kind": "PRODUCTION_PROOF"})

    def test_capacity_loss_is_counted(self):
        old = records.MAX_EVENTS
        records.MAX_EVENTS = 2
        try:
            with tempfile.TemporaryDirectory() as d:
                s = RunStore(Path(d), "a")
                r = s.create("canary")
                for _ in range(3):
                    s.append(r, {"message": "observation"})
                self.assertEqual(len(s.snapshot(r)["events"]), 2)
                self.assertEqual(s.snapshot(r)["dropped"], 1)
        finally:
            records.MAX_EVENTS = old


if __name__ == "__main__":
    unittest.main()
