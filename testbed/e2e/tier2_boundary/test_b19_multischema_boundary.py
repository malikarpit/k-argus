# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F19 — Multi-Schema Trial Intake Parser."""

from typing import Dict, Any
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)


class MultiSchemaIntakeParser:
    SUPPORTED_SCHEMAS = {
        "kargus.performance.run.v1",
        "kargus.adversarial.trial.v1",
        "kargus.partition.trial.v1",
        "1.0",
    }

    @classmethod
    def parse_record(cls, record: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(record, dict) or not record:
            raise ValueError("Record must be a non-empty dictionary")

        schema = record.get("schema") or record.get("schema_version")
        if not schema or str(schema) not in cls.SUPPORTED_SCHEMAS:
            raise ValueError(f"Unsupported schema version: {schema}")

        if schema == "kargus.performance.run.v1":
            metrics = record.get("metrics")
            if not isinstance(metrics, dict):
                raise ValueError("kargus.performance.run.v1 requires 'metrics' object")
            if metrics.get("latency_p99_us", 0) < 0:
                raise ValueError("Negative latency is invalid")

        if schema == "kargus.adversarial.trial.v1":
            metadata = record.get("metadata")
            if not isinstance(metadata, dict):
                raise ValueError("kargus.adversarial.trial.v1 requires 'metadata' object")

        return {"valid": True, "schema": schema}


def test_b19_missing_required_metrics_object():
    """B19.1: Performance run record missing 'metrics' dictionary rejected."""
    bad_rec = {"schema": "kargus.performance.run.v1", "metadata": {"run_id": "test"}}
    assert_raises(ValueError, MultiSchemaIntakeParser.parse_record, bad_rec)


def test_b19_missing_metadata_object():
    """B19.2: Adversarial trial missing 'metadata' dictionary rejected."""
    bad_rec = {"schema": "kargus.adversarial.trial.v1", "containment_outcome": {}}
    assert_raises(ValueError, MultiSchemaIntakeParser.parse_record, bad_rec)


def test_b19_empty_dict_rejected():
    """B19.3: Empty dictionary rejected."""
    assert_raises(ValueError, MultiSchemaIntakeParser.parse_record, {})


def test_b19_negative_latency_rejected():
    """B19.4: Record with negative latency rejected as corrupted."""
    bad_rec = {
        "schema": "kargus.performance.run.v1",
        "metrics": {"latency_p99_us": -5.0},
    }
    assert_raises(ValueError, MultiSchemaIntakeParser.parse_record, bad_rec)


def test_b19_future_schema_version_rejected():
    """B19.5: Unsupported future schema version (e.g. v99) rejected."""
    bad_rec = {"schema": "kargus.performance.run.v99", "metrics": {}}
    assert_raises(ValueError, MultiSchemaIntakeParser.parse_record, bad_rec)


def run_all_tests():
    test_b19_missing_required_metrics_object()
    test_b19_missing_metadata_object()
    test_b19_empty_dict_rejected()
    test_b19_negative_latency_rejected()
    test_b19_future_schema_version_rejected()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b19_multischema_boundary (5/5 tests)")
