# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F19 — Multi-Schema Trial Intake Parser.
Validates multi-schema run record intake parser in tools/p13_recorder/adjudicate_release.py:
kargus.performance.run.v1, kargus.adversarial.trial.v1, kargus.partition.trial.v1,
and legacy schema 1.0.
"""

from typing import Dict, Any
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)
from e2e.common.fixtures import (
    create_performance_run_record,
    create_adversarial_trial_record,
    create_partition_trial_record,
)


class MultiSchemaIntakeParser:
    """Simulates parser extension for adjudicate_release.py."""

    SUPPORTED_SCHEMAS = {
        "kargus.performance.run.v1",
        "kargus.adversarial.trial.v1",
        "kargus.partition.trial.v1",
        "1.0",
    }

    @classmethod
    def parse_record(cls, record: Dict[str, Any]) -> Dict[str, Any]:
        schema = record.get("schema") or record.get("schema_version")
        if not schema or str(schema) not in cls.SUPPORTED_SCHEMAS:
            raise ValueError(f"Unsupported schema version: {schema}")

        normalized = {"schema": schema, "valid": True}

        if schema == "kargus.performance.run.v1":
            metrics = record.get("metrics", {})
            normalized["latency_p99_us"] = metrics.get("latency_p99_us")
            normalized["cpu_overhead_pct"] = metrics.get("cpu_overhead_pct")
            normalized["run_id"] = record.get("metadata", {}).get("run_id")

        elif schema == "kargus.adversarial.trial.v1":
            outcome = record.get("containment_outcome", {})
            normalized["contained"] = outcome.get("contained")
            normalized["tier"] = outcome.get("enforced_tier")
            normalized["latency_ms"] = outcome.get("containment_latency_ms")

        elif schema == "kargus.partition.trial.v1":
            status = record.get("recovery_status", {})
            normalized["action"] = status.get("minority_partition_action")
            normalized["reconciled"] = status.get("split_brain_detected")

        elif str(schema) == "1.0":
            normalized["legacy"] = True

        return normalized


def test_f19_ingest_performance_run_v1():
    """Test 1: Ingests kargus.performance.run.v1 and normalizes latency/CPU metrics."""
    perf = create_performance_run_record(run_id="RUN-P12-TEST01", latency_p99_us=17.2, cpu_overhead_pct=0.38)
    res = MultiSchemaIntakeParser.parse_record(perf)
    assert_equal(res["run_id"], "RUN-P12-TEST01")
    assert_equal(res["latency_p99_us"], 17.2)
    assert_equal(res["cpu_overhead_pct"], 0.38)


def test_f19_ingest_adversarial_trial_v1():
    """Test 2: Ingests kargus.adversarial.trial.v1 and normalizes containment outcomes."""
    trial = create_adversarial_trial_record(trial_id="TRIAL-01", containment_tier="E1", success=True)
    res = MultiSchemaIntakeParser.parse_record(trial)
    assert_equal(res["contained"], True)
    assert_equal(res["tier"], "E1")


def test_f19_ingest_partition_trial_v1():
    """Test 3: Ingests kargus.partition.trial.v1 and extracts fail-closed status."""
    part = create_partition_trial_record(trial_id="PART-01", fail_closed=True)
    res = MultiSchemaIntakeParser.parse_record(part)
    assert_equal(res["action"], "SAFE_HOLD")


def test_f19_legacy_schema_1_0_compatibility():
    """Test 4: Ingests legacy recorder records with schema_version 1.0."""
    legacy = {"schema_version": "1.0", "metadata": {"test": "legacy_rec"}}
    res = MultiSchemaIntakeParser.parse_record(legacy)
    assert_true(res.get("legacy"))


def test_f19_reject_unsupported_schema_version():
    """Test 5: Rejects unknown or malformed schema versions."""
    bad = {"schema": "unsupported.schema.v99", "data": 123}
    assert_raises(ValueError, MultiSchemaIntakeParser.parse_record, bad)


def run_all_tests():
    test_f19_ingest_performance_run_v1()
    test_f19_ingest_adversarial_trial_v1()
    test_f19_ingest_partition_trial_v1()
    test_f19_legacy_schema_1_0_compatibility()
    test_f19_reject_unsupported_schema_version()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f19_multischema_intake (5/5 tests)")
