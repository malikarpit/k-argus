import json
import tempfile
import unittest
from pathlib import Path
from p13_recorder import RecordError, add_artifact, init_root, new_run, seal_run, update_status, validate_record, load_record

class RecorderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "research"
        init_root(self.root)
        self.run_path = new_run(self.root, "P10-C01-R01", "P10-C01", "H10", component="ASSESSMENT", scenario="compromise-pilot")

    def tearDown(self): self.tmp.cleanup()

    def test_new_run_is_planned_not_empirical(self):
        record = load_record(self.run_path)
        self.assertEqual(record["status"]["execution"], "PLANNED")
        self.assertEqual(record["status"]["validity"], "PENDING")
        self.assertEqual(record["status"]["analysis"], "NOT_ANALYZED")
        self.assertEqual(validate_record(record, self.root), [])

    def test_valid_run_requires_completed_and_validated_oracles(self):
        update_status(self.run_path, execution="STARTED")
        record = load_record(self.run_path)
        record["validation"].update({"stimulus_confirmed": True, "configuration_verified": True, "instrumentation_healthy": True, "oracle_healthy": True})
        self.run_path.write_text(json.dumps(record), encoding="utf-8")
        update_status(self.run_path, execution="COMPLETED", validity="VALID")
        self.assertEqual(validate_record(load_record(self.run_path), self.root), [])

    def test_invalid_run_requires_reason(self):
        with self.assertRaises(RecordError): update_status(self.run_path, validity="INVALID")
        update_status(self.run_path, validity="INVALID", invalid_reason="oracle unavailable")
        record = load_record(self.run_path)
        self.assertEqual(record["invalid_reason"], "oracle unavailable")
        self.assertEqual(validate_record(record, self.root), [])

    def test_seal_detects_artifact_tampering(self):
        artifact = self.root / "artifacts/raw/sample.json"; artifact.parent.mkdir(parents=True, exist_ok=True); artifact.write_text('{"event":"known"}\n', encoding="utf-8")
        add_artifact(self.root, self.run_path, artifact, "raw", "sample-event"); seal_run(self.root, self.run_path)
        self.assertEqual(validate_record(load_record(self.run_path), self.root), [])
        artifact.write_text('{"event":"tampered"}\n', encoding="utf-8")
        self.assertTrue(any("hash mismatch" in e for e in validate_record(load_record(self.run_path), self.root)))

    def test_artifact_path_escape_is_rejected(self):
        outside = Path(self.tmp.name) / "outside.txt"; outside.write_text("outside", encoding="utf-8")
        with self.assertRaises(RecordError): add_artifact(self.root, self.run_path, outside, "raw", "escape")

    def test_sealed_record_detects_post_seal_edit(self):
        seal_run(self.root, self.run_path); record = load_record(self.run_path); record["stimulus"]["expected_behavior"] = "changed after seal"
        self.run_path.write_text(json.dumps(record), encoding="utf-8")
        self.assertIn("record_sha256 mismatch; record changed after sealing", validate_record(load_record(self.run_path), self.root))

if __name__ == "__main__": unittest.main(verbosity=2)
