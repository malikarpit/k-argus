# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D27/M1.
Comprehensive verification for Pass D27/M1:
- Read-only audience console contract smoke
- Zero-mutation barrier check (zero write/actuation methods)
- 10-node matrix representation and flood resilience
"""

import os
import sys

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_not_in,
    assert_true,
)

from testbed.phase2.guest.d27_console_contract import (
    CONSOLE_CONTRACT_SCHEMA_VERSION,
    ReadOnlyConsoleConsumer,
)


def test_d27_zero_mutation_barrier() -> None:
    """Pass D27/M1: Audience console plane possesses zero mutation or actuation routes."""
    consumer = ReadOnlyConsoleConsumer()
    is_safe, violations = consumer.verify_zero_mutation_barrier()
    assert_true(is_safe)
    assert_equal(len(violations), 0)


def test_d27_console_schema_smoke_and_node_matrix() -> None:
    """Pass D27/M1: Emits frozen console schema representing all 10 nodes with system metrics."""
    consumer = ReadOnlyConsoleConsumer()
    snapshot = consumer.build_console_snapshot()

    assert_equal(snapshot.schema_version, CONSOLE_CONTRACT_SCHEMA_VERSION)
    assert_equal(snapshot.cluster_readiness, "READY")
    assert_equal(len(snapshot.node_matrix), 10)

    # Validate node IDs N01..N10
    node_set = {n.node_id for n in snapshot.node_matrix}
    for i in range(1, 11):
        assert_in(f"N{i:02d}", node_set)

    # Flood resilience
    flood_res = consumer.simulate_polling_flood_resilience(request_count=100)
    assert_false(flood_res["backend_degraded"])
    assert_equal(flood_res["requests_serviced"], 100)
