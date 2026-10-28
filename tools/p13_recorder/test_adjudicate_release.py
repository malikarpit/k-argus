"""C12-B08-R01: integrity intake and truthful blocked release outputs."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import adjudicate_release as release
from p13_recorder import add_artifact, init_root, load_record, new_run, seal_run


class ReleaseAdjudicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.research = self.root / "research"
        init_root(self.research)
        self.runs = self.research / "records/runs"
        for name, value in (("REPO_ROOT", self.root), ("RUNS_DIR", self.runs)):
            patcher = patch.object(release, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        output = redirect_stdout(StringIO())
        output.__enter__()
        self.addCleanup(output.__exit__, None, None, None)

    def sealed_record(self):
        path = new_run(self.research, "RUN-INTAKE", "INTAKE-CONTROL")
        record = load_record(path)
        record["status"].update(execution="COMPLETED", validity="VALID")
        record["validation"].update(
            stimulus_confirmed=True, configuration_verified=True,
            instrumentation_healthy=True, oracle_healthy=True,
        )
        path.write_text(json.dumps(record), encoding="utf-8")
        artifact = self.research / "artifacts/raw/control.json"
        artifact.write_text('{"observations": [1]}', encoding="utf-8")
        add_artifact(self.research, path, artifact, "raw", "intake-control")
        seal_run(self.research, path)
        return path, artifact

    def test_sealed_record_passes_integrity_without_implying_claim_support(self):
        self.sealed_record()
        engine = release.ReleaseAdjudicationEngine()
        engine.ingest_runs()
        self.assertEqual(list(engine.runs), ["RUN-INTAKE"])
        self.assertEqual(engine.intake_errors, [])
        engine.evaluate_claims()
        self.assertEqual({c["status"] for c in engine.claim_evaluations}, {"NOT_TESTED"})

    def test_tampering_is_rejected_and_previous_intake_is_cleared(self):
        _, artifact = self.sealed_record()
        engine = release.ReleaseAdjudicationEngine()
        engine.ingest_runs()
        self.assertEqual(len(engine.runs), 1)
        artifact.write_text("tampered", encoding="utf-8")
        engine.ingest_runs()
        self.assertEqual(engine.runs, {})
        self.assertEqual(len(engine.intake_errors), 1)

    def test_repeated_claim_evaluation_does_not_duplicate_claims(self):
        engine = release.ReleaseAdjudicationEngine()
        engine.evaluate_claims()
        engine.evaluate_claims()
        self.assertEqual(len(engine.claim_evaluations), 20)

    def test_malformed_nested_record_is_rejected(self):
        (self.runs / "RUN-BAD.json").write_text('[]', encoding="utf-8")
        engine = release.ReleaseAdjudicationEngine()
        engine.ingest_runs()
        self.assertEqual(engine.runs, {})
        self.assertEqual(len(engine.intake_errors), 1)

    def test_execute_writes_consistent_blocked_artifacts(self):
        self.sealed_record()
        engine = release.ReleaseAdjudicationEngine()
        engine.execute()
        decision = json.loads((self.root / "RELEASE_DECISION.json").read_text())
        summary = json.loads((self.runs / "C12-B08-adjudication.json").read_text())
        report = (self.root / "docs/reports/RELEASE_DECISION_C12.md").read_text()
        self.assertEqual(decision["verdict"], "NO_GO")
        self.assertFalse(decision["c13_eligible"])
        self.assertEqual(decision["claim_ledger_summary"]["supported_claims"], 0)
        self.assertEqual(decision["claim_ledger_summary"]["not_tested_claims"], 20)
        self.assertIsNone(decision["provenance_and_security"]["air_gapped_reproducible"])
        self.assertFalse(summary["all_criteria_met"])
        self.assertEqual(summary["recommendation"], "REMAIN_BLOCKED")
        self.assertIn("NO_GO (RELEASE_BLOCKED)", report)
        self.assertNotIn("PASSED", report)
        self.assertNotIn("RELEASE_CANDIDATE_APPROVED", report)

    def test_cli_returns_failure_for_blocked_release(self):
        with patch.object(release.ReleaseAdjudicationEngine, "execute"):
            self.assertEqual(release.main(), 1)


if __name__ == "__main__":
    unittest.main()
