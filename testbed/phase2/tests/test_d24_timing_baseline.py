"""
Unit tests for D24 Native Timing Baseline and Milestone M1 Exit Gate Certification.
"""

import hashlib
import json
import os
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest import d24_timing_baseline as baseline
from testbed.phase2.guest.d24_timing_baseline import (
    StageLatencyBenchmarker,
    ResourceFootprintTracker,
    MilestoneEffortEstimator,
    MilestoneM1ExitCertifier,
    LATENCY_BUDGETS_US,
    ADR0027_NOMINAL_TARGETS
)


class TestD24TimingBaseline(unittest.TestCase):
    def test_stage_latency_benchmarking(self):
        bench = StageLatencyBenchmarker(repetitions=25)
        results = bench.benchmark_stages()

        self.assertEqual(results["repetitions"], 25)
        self.assertEqual(results["scope"], "PYTHON_FIXTURE")
        self.assertEqual(results["native_timing_status"], "NOT_RUN")

        stages = results["stages"]
        for stage_name, budget in LATENCY_BUDGETS_US.items():
            self.assertIn(stage_name, stages)
            sdata = stages[stage_name]
            self.assertEqual(sdata["budget_us"], budget)
            self.assertLessEqual(sdata["min_us"], sdata["median_us"])
            self.assertLessEqual(sdata["median_us"], sdata["max_us"])
            self.assertLessEqual(sdata["p95_us"], sdata["max_us"])

    def test_resource_footprint_tracking(self):
        with patch.object(ResourceFootprintTracker, "measure_rss_mb", return_value=40.0):
            footprint = ResourceFootprintTracker.measure_footprint()
        self.assertEqual(footprint["scope"], "PYTHON_FIXTURE_PROCESS")
        self.assertEqual(footprint["measured_rss_mb"], 40.0)
        self.assertFalse(footprint["rss_within_target"])
        self.assertIsNone(footprint["adr0027_compliant"])
        self.assertEqual(footprint["target_rss_mb"], ADR0027_NOMINAL_TARGETS["max_rss_mb"])

    def test_milestone_effort_estimator(self):
        state = {
            "cards": {"D00": {"passes": {"M1": {"id": "D00/M1", "status": "PASS"}}}},
            "milestones": {"M1": {"pass_order": ["D00/M1"]}},
            "goal_execution": {"canonical_pass_counts": {"PASS": 22}},
        }
        with patch.object(baseline, "_read_execution_state", return_value=state):
            estimates = MilestoneEffortEstimator.generate_estimates()
        self.assertEqual(estimates["m1_actuals"]["passes_completed"], 1)
        self.assertEqual(estimates["milestone_forecasts"]["M2"]["estimate"]["status"], "UNESTIMATED")
        self.assertEqual(estimates["aggregate_forecast"]["total_passes_remaining"], 0)

    def test_milestone_m1_exit_certification(self):
        with TemporaryDirectory() as root_dir:
            root = Path(root_dir)
            state_path = root / ".agents/plans/phase-2-demo-state.json"
            state_path.parent.mkdir(parents=True)
            receipt = root / "receipt.json"
            receipt.write_text('{"status":"PASS"}')
            refs = [{"path": receipt.name, "sha256": hashlib.sha256(receipt.read_bytes()).hexdigest()}]
            order = MilestoneM1ExitCertifier.M1_PASSES
            state = {
                "milestones": {"M1": {"pass_order": order, "status": "COMPLETE", "evidence": refs}},
                "cards": {
                    pid.split("/")[0]: {"passes": {"M1": {"id": pid, "status": "PASS", "evidence": refs}}}
                    for pid in order
                },
            }
            pending = state["cards"]["D12"]["passes"]["M1"]
            pending["status"] = "NOT_RUN"
            state_path.write_text(json.dumps(state))
            with patch.object(baseline, "REPO_ROOT", root_dir):
                cert = MilestoneM1ExitCertifier.audit_m1_exit(5)
                self.assertEqual(cert["exit_gate"], "NOT_CERTIFIED")
                self.assertEqual(cert["passes_passed"], 21)
                self.assertEqual(cert["pass_status_map"]["D12/M1"], "NOT_RUN")
                self.assertEqual(cert["exit_criteria_attestation"], [])

                pending["status"] = "PASS"
                state_path.write_text(json.dumps(state))
                self.assertEqual(MilestoneM1ExitCertifier.audit_m1_exit(5)["exit_gate"], "RECORDED_COMPLETE")

                receipt.write_text('{"status":"CHANGED"}')
                cert = MilestoneM1ExitCertifier.audit_m1_exit(5)
                self.assertEqual(cert["exit_gate"], "NOT_CERTIFIED")
                self.assertEqual(cert["pass_status_map"]["D12/M1"], "UNVERIFIED_EVIDENCE")


if __name__ == "__main__":
    unittest.main()
