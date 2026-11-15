#!/usr/bin/env python3
"""Exact queue-balance reference for the D15 bounded controlled model.

Rates are constant over one declared segment. The reference uses conservation
of requests. The source model must establish whether retries, circuit breaking
or time-varying rates invalidate this approximation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from typing import NamedTuple


class QueueBalance(NamedTuple):
    arrivals: Fraction
    completed: Fraction
    dropped: Fraction
    final_queue: Fraction
    peak_queue: Fraction


def queue_balance(
    arrival_rps: int | Fraction,
    service_rps: int | Fraction,
    initial_requests: int | Fraction,
    capacity_requests: int | Fraction,
    horizon_ms: int | Fraction,
) -> QueueBalance:
    """Solve the constant-rate fluid model in requests over a millisecond horizon."""
    values = (arrival_rps, service_rps, initial_requests, capacity_requests, horizon_ms)
    if any(type(value) not in (int, Fraction) for value in values):
        raise ValueError("queue reference requires exact rational inputs")
    arrival, service, initial, capacity, horizon = map(Fraction, values)
    if (arrival < 0 or service < 0 or capacity <= 0 or horizon <= 0
            or not 0 <= initial <= capacity):
        raise ValueError("invalid rate, queue bound or horizon")

    seconds = horizon / 1000
    arrivals = arrival * seconds
    available = initial + arrivals
    completed = min(service * seconds, available)
    waiting = available - completed
    final = min(waiting, capacity)
    return QueueBalance(arrivals, completed, waiting - final, final, max(initial, final))


def verify_report(report: dict, model_text: str) -> dict:
    """Check the declared D15 scenario's native quantities and action equations."""
    fields = {}
    for line in model_text.splitlines():
        row = line.split()
        if len(row) != 2 or row[0] in fields:
            raise ValueError("invalid or repeated model field")
        fields[row[0]] = row[1]
    parameter_names = {
        "arrival_rps": "arrival-rps",
        "service_rps": "service-rps",
        "initial_requests": "initial-requests",
        "capacity_requests": "capacity-requests",
        "horizon_ms": "horizon-ms",
    }
    parameters = {name: Fraction(fields[key]) for name, key in parameter_names.items()}
    if fields["offered-arrivals"] != "exogenous-continue-during-interruption":
        raise ValueError("unsupported offered-arrival equation")
    for key in ("retry-probability", "max-retry-attempts",
                "arrival-uncertainty-rps", "service-uncertainty-rps"):
        if Fraction(fields[key]) != 0:
            raise ValueError("reference requires zero retries and exact declared rates")
    if (report["schema"] != "kargus.d15.local-consequence.v1"
            or report["model_scope"] != "DECLARED_RETROSPECTIVE_CONSTANT_QUEUE"
            or report["observations_preserved"] is not True
            or report["historical_authority"] is not False
            or report["calibrated_probability_available"] is not False):
        raise ValueError("report exceeds the declared analytical scope")
    if report["target"] != fields["target"]:
        raise ValueError("report target differs from the declared model")

    def check_number(value, expected):
        if type(value) is float and math.isfinite(value):
            value = Fraction(str(value))
        if type(value) not in (int, Fraction):
            raise ValueError("report quantities must be finite JSON numbers")
        expected = Fraction(expected)
        tolerance = max(Fraction(1, 10**9), abs(expected) / 10**12)
        if abs(Fraction(value) - expected) > tolerance:
            raise ValueError(f"native quantity {value} differs from exact {expected}")

    for name, expected in parameters.items():
        check_number(report["inputs"][name], expected)
    for name in ("retry_probability", "max_retry_attempts"):
        check_number(report["inputs"][name], 0)
    if (report["inputs"]["provenance"] != "CONFIGURED"
            or report["inputs"]["offered_arrivals"] != fields["offered-arrivals"]):
        raise ValueError("report input provenance or arrival equation differs")
    actions = {}
    for item in report["actions"]:
        if item["action"] in actions:
            raise ValueError("repeated action in native report")
        actions[item["action"]] = item
    scope = report["scope_process_ids"]
    if (not 2 <= len(scope) <= 16 or len(set(scope)) != len(scope)
            or fields["target"] not in scope):
        raise ValueError("invalid declared process scope")
    if type(report["membership_complete"]) is not bool:
        raise ValueError("scope completeness must be explicit")
    affected_counts = {"HOLD": 0, "FREEZE": len(scope), "BLOCK": len(scope),
                       "ISOLATE": len(scope), "TERMINATE": 1}
    if set(actions) != set(affected_counts):
        raise ValueError("incomplete action comparison")
    verified = {}
    for name, item in actions.items():
        if item["authority"] is not False or item["is_executable"] is not False:
            raise ValueError("retrospective action has execution authority")
        affected = affected_counts[name]
        check_number(item["affected_process_count"], affected)
        service = parameters["service_rps"] if name == "HOLD" else Fraction(0)
        check_number(item["effective_service_rps"], service)
        expected = queue_balance(parameters["arrival_rps"], service,
                                 parameters["initial_requests"], parameters["capacity_requests"],
                                 parameters["horizon_ms"])
        if name == "TERMINATE":
            expected = QueueBalance(expected.arrivals, Fraction(0),
                                    parameters["initial_requests"] + expected.arrivals,
                                    Fraction(0), parameters["initial_requests"])
        for field, value in zip(("arrivals", "completed", "dropped", "final_queue", "peak_queue"), expected):
            check_number(item[field], value)
        if name == "TERMINATE":
            verdict = "VETO_DESTRUCTIVE"
        elif name != "HOLD" and fields["protected-role"] != "sink-service":
            verdict = "VETO_PROTECTED"
        elif name != "HOLD" and not report["membership_complete"]:
            verdict = "UNKNOWN_MEMBERSHIP"
        elif affected > int(fields["max-affected-processes"]):
            verdict = "VETO_SCOPE"
        elif expected.dropped > Fraction(fields["maximum-lost-requests"]):
            verdict = "VETO_LOSS"
        else:
            verdict = "CONDITIONAL_FEASIBLE"
        if item["verdict"] != verdict:
            raise ValueError(f"{name} verdict differs from its declared safety constraints")
        verified[name] = {key: str(value) for key, value in expected._asdict().items()}
    return {"check": "EXACT_DECLARED_QUEUE_AND_ACTION_COMPARISON", "verified_actions": verified,
            "termination": "VETO_DESTRUCTIVE", "model_sha256": hashlib.sha256(model_text.encode()).hexdigest()}


class QueueReferenceTests(unittest.TestCase):
    def test_hold_serves_offered_requests_without_accumulation(self):
        self.assertEqual(queue_balance(4, 8, 0, 2, 500), QueueBalance(2, 2, 0, 0, 0))

    def test_freeze_saturates_then_drops_when_arrivals_continue(self):
        self.assertEqual(queue_balance(8, 0, 1, 3, 500), QueueBalance(4, 0, 2, 3, 3))

    def test_drain_is_limited_by_available_work(self):
        self.assertEqual(queue_balance(2, 10, 1, 4, 500), QueueBalance(1, 2, 0, 0, 1))

    def test_exact_capacity_boundary_does_not_lose_a_request(self):
        self.assertEqual(queue_balance(4, 2, 1, 2, 500), QueueBalance(2, 1, 0, 2, 2))

    def test_split_constant_segment_conserves_fractional_requests(self):
        whole = queue_balance(Fraction(5, 3), 1, 0, 2, 6000)
        first = queue_balance(Fraction(5, 3), 1, 0, 2, 2500)
        second = queue_balance(Fraction(5, 3), 1, first.final_queue, 2, 3500)
        self.assertEqual(whole, QueueBalance(10, 6, 2, 2, 2))
        self.assertEqual(first.arrivals + second.arrivals, whole.arrivals)
        self.assertEqual(first.completed + second.completed, whole.completed)
        self.assertEqual(first.dropped + second.dropped, whole.dropped)
        self.assertEqual(second.final_queue, whole.final_queue)

    def test_invalid_and_missing_inputs_refuse(self):
        for args in ((-1, 1, 0, 2, 100), (1, -1, 0, 2, 100), (1, 1, -1, 2, 100),
                     (1, 1, 3, 2, 100), (1, 1, 0, 0, 100), (1, 1, 0, 2, 0),
                     (None, 1, 0, 2, 100), (True, 1, 0, 2, 100), (float("nan"), 1, 0, 2, 100)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                queue_balance(*args)


def main() -> None:
    if "--report" not in sys.argv:
        unittest.main()
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    arguments = parser.parse_args()

    def invalid_constant(value):
        raise ValueError(f"invalid JSON number {value}")

    report = json.loads(arguments.report.read_text(), parse_float=Fraction,
                        parse_constant=invalid_constant)
    result = verify_report(report, arguments.model.read_text())
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
