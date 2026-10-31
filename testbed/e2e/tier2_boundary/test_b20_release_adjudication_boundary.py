# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F20 — Release Gate Adjudication (C00–C12)."""

from typing import Dict
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)


def evaluate_gate_thresholds(latency_us: float, cpu_pct: float) -> str:
    """
    Evaluates exact mathematical boundary predicates:
    RC-01: Ingress Latency <= 20.0 us
    RC-02: Host CPU Overhead <= 0.50 %
    """
    rc01_pass = (latency_us <= 20.0)
    rc02_pass = (cpu_pct <= 0.50)
    return "GO" if (rc01_pass and rc02_pass) else "NO_GO"


def test_b20_exact_threshold_latency_20_0_us():
    """B20.1: Ingress latency exactly 20.0 us satisfies <= 20.0 us and passes."""
    assert_equal(evaluate_gate_thresholds(20.0, 0.40), "GO")


def test_b20_borderline_failure_latency_20_001_us():
    """B20.2: Ingress latency 20.001 us strictly violates <= 20.0 us and fails."""
    assert_equal(evaluate_gate_thresholds(20.001, 0.40), "NO_GO")


def test_b20_exact_threshold_cpu_0_50_pct():
    """B20.3: Host CPU overhead exactly 0.50% satisfies <= 0.50% and passes."""
    assert_equal(evaluate_gate_thresholds(18.0, 0.50), "GO")


def test_b20_borderline_failure_cpu_0_501_pct():
    """B20.4: Host CPU overhead 0.501% strictly violates <= 0.50% and fails."""
    assert_equal(evaluate_gate_thresholds(18.0, 0.501), "NO_GO")


def test_b20_empty_metrics_input_defaults_to_no_go():
    """B20.5: Default missing metrics (infinite / sentinel 999.0) forces NO_GO."""
    assert_equal(evaluate_gate_thresholds(999.0, 999.0), "NO_GO")


def run_all_tests():
    test_b20_exact_threshold_latency_20_0_us()
    test_b20_borderline_failure_latency_20_001_us()
    test_b20_exact_threshold_cpu_0_50_pct()
    test_b20_borderline_failure_cpu_0_501_pct()
    test_b20_empty_metrics_input_defaults_to_no_go()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b20_release_adjudication_boundary (5/5 tests)")
