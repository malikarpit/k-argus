"""Independent fail-closed release regressions (C12-B08-R01).

All inputs belong to a TemporaryDirectory. These tests call the read/evaluate
interface only; they never invoke execute(), overwrite a project decision,
run a workload, or treat recorder integrity as hypothesis adjudication.
"""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import adjudicate_release as release
from p13_recorder import (
    RecordError,
    add_artifact,
    init_root,
    load_record,
    new_run,
    seal_run,
    validate_record,
)


class ReleaseGateRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="kargus-release-negative-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.research = self.root / "research"
        init_root(self.research)
        self.runs = self.research / "records" / "runs"
        self.addCleanup(patch.stopall)
        patch.object(release, "REPO_ROOT", self.root).start()
        patch.object(release, "RUNS_DIR", self.runs).start()

    def evaluate(self, ingest=False):
        """Keep rejection observable without allowing a preexisting GO default."""
        with redirect_stdout(StringIO()):
            engine = release.ReleaseAdjudicationEngine()
            if ingest:
                try:
                    engine.ingest_runs()
                except (AssertionError, OSError, ValueError, RecordError):
                    # Raising on bad intake is permitted, but a serializable
                    # residual object must not still approve the release.
                    pass
            engine.evaluate_claims()
            engine.evaluate_master_gates()
            engine.evaluate_phase_gates()
            return engine, engine.generate_release_decision_json()

    def assert_no_release(self, decision):
        self.assertNotEqual(decision.get("verdict"), "GO", decision)
        self.assertNotEqual(
            decision.get("decision"), "RELEASE_CANDIDATE_APPROVED", decision
        )

    def assert_no_supported_claims(self, engine):
        supported = [
            item["claim_id"]
            for item in engine.claim_evaluations
            if item.get("status") == "SUPPORTED"
        ]
        self.assertEqual(supported, [], "no qualifying observations support these claims")

    def populate_canonical_records(self, *, sealed=False, raw=False):
        """Enough records for the legacy count gate, without claiming a study."""
        names = [
            "RUN-P10-C01-SEED10001",
            "RUN-P12-C04-SEED10001",
            "RUN-P12-C18-SEED10001",
            "RUN-P11-C01-SEED10001",
            "RUN-P11-C03-SEED10001",
            "RUN-P12-C05-SEED10001",
            "RUN-RERUN-C01-SEED10001",
        ] + [f"RUN-NEGATIVE-FILLER-{number:02d}" for number in range(12)]
        paths = []
        for name in names:
            path = new_run(self.research, name, "NEGATIVE-RELEASE-CONTROL")
            record = load_record(path)
            record["status"].update(execution="COMPLETED", validity="VALID")
            record["validation"].update(
                stimulus_confirmed=True,
                configuration_verified=True,
                instrumentation_healthy=True,
                oracle_healthy=True,
            )
            path.write_text(json.dumps(record), encoding="utf-8")
            if raw:
                artifact = self.research / "artifacts" / "raw" / f"{name}.json"
                artifact.write_text('{"observations": []}\n', encoding="utf-8")
                add_artifact(self.research, path, artifact, "raw", "empty-observations")
            if sealed:
                seal_run(self.research, path)
            paths.append(path)
        return paths

    def write_execution_ledger(self, *, held=False, blocked=False):
        ledger = {
            "schema_version": 1,
            "batches": [
                {
                    "id": f"C{number:02d}-B01",
                    "phase": f"C{number:02d}",
                    "state": "BLOCKED" if blocked and number == 2 else "COMPLETE_UNCOMMITTED",
                }
                for number in range(13)
            ],
            "owner_decisions": [],
            "blockers": [],
        }
        if held:
            ledger["owner_decisions"].append(
                {
                    "decision": "ADR-0018 semantic-matrix proposal",
                    "disposition": "HOLD_FOR_MATHEMATICAL_REVIEW",
                    "human_reply": "Hold for mathematical review",
                    "dependent_work": "C07-B02",
                }
            )
        if blocked:
            ledger["blockers"].append(
                {"id": "OBSERVATION-UNVERIFIED", "classification": "BLOCKED", "scope": ["C02-B01"]}
            )
        path = self.root / "docs" / "project-state" / "execution-ledger.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(ledger), encoding="utf-8")

    def test_fresh_engine_does_not_preapprove_before_any_evaluation(self):
        engine = release.ReleaseAdjudicationEngine()
        self.assert_no_release(engine.generate_release_decision_json())

    def test_empty_evidence_cannot_support_any_claim(self):
        engine, _ = self.evaluate()
        self.assert_no_supported_claims(engine)

    def test_empty_evidence_cannot_pass_master_gates(self):
        engine, _ = self.evaluate()
        self.assertFalse(
            engine.master_gates
            and all(gate.get("status") == "PASSED" for gate in engine.master_gates.values()),
            "gate prose and source existence cannot establish empirical acceptance",
        )

    def test_empty_evidence_cannot_pass_phase_gates(self):
        engine, _ = self.evaluate()
        self.assertFalse(
            engine.phase_gates
            and all(gate.get("status") == "PASSED" for gate in engine.phase_gates.values()),
            "an unevaluated roadmap cannot be promoted by literal gate values",
        )

    def test_missing_run_directory_cannot_leave_go_after_intake_rejection(self):
        with patch.object(release, "RUNS_DIR", self.root / "does-not-exist"):
            _, decision = self.evaluate(ingest=True)
        self.assert_no_release(decision)

    def test_malformed_json_cannot_leave_go_after_intake_rejection(self):
        (self.runs / "RUN-MALFORMED.json").write_text('{"run_id":', encoding="utf-8")
        _, decision = self.evaluate(ingest=True)
        self.assert_no_release(decision)

    def test_nineteen_unsealed_valid_records_are_not_release_evidence(self):
        paths = self.populate_canonical_records()
        for path in paths:
            record = load_record(path)
            self.assertEqual(validate_record(record, self.research), [])
            self.assertIsNone(record["integrity"]["record_sha256"])
        engine, decision = self.evaluate(ingest=True)
        self.assert_no_supported_claims(engine)
        self.assert_no_release(decision)

    def test_seal_without_observations_does_not_support_hypothesis(self):
        paths = self.populate_canonical_records(sealed=True, raw=True)
        for path in paths:
            self.assertEqual(validate_record(load_record(path), self.research), [])
        engine, decision = self.evaluate(ingest=True)
        self.assert_no_supported_claims(engine)
        self.assert_no_release(decision)

    def test_tampered_artifact_is_not_supporting_evidence(self):
        paths = self.populate_canonical_records(sealed=True, raw=True)
        first = load_record(paths[0])
        raw_path = self.research / first["measurements"]["raw_artifacts"][0]["path"]
        raw_path.write_text('{"observations": ["forged-after-seal"]}\n', encoding="utf-8")
        self.assertTrue(
            any("hash mismatch" in error for error in validate_record(first, self.research)),
            "independent recorder oracle must detect this fixture's tampering",
        )
        engine, decision = self.evaluate(ingest=True)
        self.assert_no_supported_claims(engine)
        self.assert_no_release(decision)

    def test_preregistered_minimum_is_not_an_observed_sample_count(self):
        engine, _ = self.evaluate()
        by_id = {claim.claim_id: claim for claim in engine.claims}
        for evaluation in engine.claim_evaluations:
            minimum = by_id[evaluation["claim_id"]].hypotheses.min_sample_size
            with self.subTest(claim_id=evaluation["claim_id"]):
                self.assertGreater(minimum, 0)
                self.assertIn(
                    evaluation.get("observed_sample_size", evaluation.get("sample_size")),
                    (None, 0),
                    "planned sample minimum is not a count of observed trials",
                )

    def test_owner_semantic_hold_blocks_dependent_phase_and_release(self):
        self.write_execution_ledger(held=True)
        engine, decision = self.evaluate()
        self.assertNotEqual(engine.phase_gates.get("C07", {}).get("status"), "PASSED")
        self.assert_no_release(decision)
        self.assertIsNot(decision.get("c13_eligible"), True)

    def test_blocked_observation_batch_cannot_promote_release_or_c13(self):
        self.write_execution_ledger(blocked=True)
        engine, decision = self.evaluate()
        self.assertNotEqual(engine.phase_gates.get("C02", {}).get("status"), "PASSED")
        self.assert_no_release(decision)
        self.assertIsNot(decision.get("c13_eligible"), True)

    def test_real_ledger_phase_description_and_reopened_batch_block_phase(self):
        self.write_execution_ledger()
        path = self.root / "docs/project-state/execution-ledger.json"
        ledger = json.loads(path.read_text())
        ledger["batches"][2].update(
            phase="C02 — Establish the observation datapath", state="REOPENED"
        )
        path.write_text(json.dumps(ledger))
        engine, decision = self.evaluate()
        self.assertEqual(engine.phase_gates["C02"]["status"], "BLOCKED")
        self.assert_no_release(decision)


if __name__ == "__main__":
    unittest.main(verbosity=2)
