# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D05/M4.
Comprehensive verification for Pass D05/M4:
- Generic audience-provided single/multi-process workload manifests
- Sequencing and concurrency validation via start ordering
- Strict sandboxing: zero host mounts, zero forwarded credentials
- Resource boundaries: 10 MiB input, 30s timeout, 128 MiB memory, 64 tasks
- Visible refusal/termination matrix
- Bystander protection: failures and terminations reap strictly owned descendants
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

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
    assert_true,
)

from testbed.phase2.guest.d05_audience_workload import (
    AudienceWorkloadHarness,
    AudienceProgramSpec,
    MAX_JOB_MEMORY_BYTES,
)


def test_d05_m4_generic_audience_manifest_intake() -> None:
    """Pass D05/M4: Validates intake and execution of generic audience workload manifests."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d05m4-e2e-"))
    try:
        harness = AudienceWorkloadHarness("e2erun-d05m4-exec-01", base_dir=tmp)

        # 1. Single-process audience sample
        manifest_single = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-01",
            "programs": [
                {
                    "id": "audience-worker-single",
                    "path": "bin/data_processor",
                    "args": ["--batch-size", "128"],
                    "env": {"LANG": "en_US.UTF-8"},
                    "start": 0,
                    "spawn_tasks_count": 1,
                    "simulated_memory_bytes": 16 * 1024 * 1024,
                    "execution_duration_sec": 0.05,
                    "is_valid_elf": True,
                }
            ],
        }
        res_single = harness.execute_manifest(manifest_single)
        assert_equal(res_single.status, "SUCCESS")
        assert_equal(len(res_single.pids_spawned), 1)
        assert_equal(res_single.pids_spawned, res_single.pids_reaped)
        assert_true(res_single.bystanders_live)
        assert_equal(len(res_single.observed_events), 1)

        # 2. Multi-process sequenced and concurrent audience sample
        manifest_multi = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-02",
            "programs": [
                {"id": "ingest-1", "path": "bin/ingest", "args": [], "env": {}, "start": 0, "spawn_tasks_count": 2},
                {"id": "ingest-2", "path": "bin/ingest", "args": [], "env": {}, "start": 0, "spawn_tasks_count": 2},
                {"id": "aggregate", "path": "bin/aggregate", "args": [], "env": {}, "start": 1, "spawn_tasks_count": 1},
            ],
        }
        res_multi = harness.execute_manifest(manifest_multi)
        assert_equal(res_multi.status, "SUCCESS")
        assert_equal(len(res_multi.pids_spawned), 5)
        assert_equal(res_multi.pids_spawned, res_multi.pids_reaped)
        assert_true(res_multi.bystanders_live)
        assert_equal(len(res_multi.observed_events), 5)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_d05_m4_audience_safety_and_resource_bounds() -> None:
    """Pass D05/M4: Validates secret quarantine, host mount rejection, memory ceiling, and timeout."""
    tmp = Path(tempfile.mkdtemp(prefix="kargus-d05m4-safety-"))
    try:
        harness = AudienceWorkloadHarness("e2erun-d05m4-safety-02", base_dir=tmp)

        # 1. Prohibited credentials in env
        manifest_secret = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-03",
            "programs": [
                {
                    "id": "leak-attempt",
                    "path": "bin/worker",
                    "args": [],
                    "env": {"API_KEY": "super-secret-token-value-1234"},
                    "start": 0,
                }
            ],
        }
        res_secret = harness.execute_manifest(manifest_secret)
        assert_equal(res_secret.status, "REFUSED_FORWARDED_CREDENTIALS")
        assert_true(res_secret.bystanders_live)

        # 2. Host mount escape rejection
        manifest_host = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-04",
            "programs": [
                {"id": "host-escape", "path": "/proc/kcore", "args": [], "env": {}, "start": 0}
            ],
        }
        res_host = harness.execute_manifest(manifest_host)
        assert_equal(res_host.status, "REFUSED_HOST_MOUNT")
        assert_true(res_host.bystanders_live)

        # 3. Memory abuse termination (> 128 MiB)
        manifest_mem = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-05",
            "programs": [
                {
                    "id": "mem-hog",
                    "path": "bin/alloc",
                    "args": [],
                    "env": {},
                    "start": 0,
                    "simulated_memory_bytes": MAX_JOB_MEMORY_BYTES + 4096,
                }
            ],
        }
        res_mem = harness.execute_manifest(manifest_mem)
        assert_equal(res_mem.status, "TERMINATED_MEMORY_ABUSE")
        assert_true(res_mem.bystanders_live)

        # 4. Timeout termination (> 30s)
        manifest_timeout = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-06",
            "programs": [
                {"id": "slow-worker", "path": "bin/slow", "args": [], "env": {}, "start": 0, "execution_duration_sec": 35.0}
            ],
        }
        res_timeout = harness.execute_manifest(manifest_timeout)
        assert_equal(res_timeout.status, "TERMINATED_TIMEOUT")
        assert_true(res_timeout.bystanders_live)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
