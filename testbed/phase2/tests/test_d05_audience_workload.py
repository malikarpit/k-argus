# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D05/M4 Generic Audience-Provided Workload Manifest Validation and Execution Harness.
"""

from __future__ import annotations

import os
import sys
import unittest

guest_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest"))
if guest_dir not in sys.path:
    sys.path.insert(0, guest_dir)

from d05_audience_workload import (
    AudienceProgramSpec,
    AudienceWorkloadHarness,
    validate_audience_manifest_document,
    WorkloadIntakeError,
    MAX_INPUT_BYTES,
    MAX_JOB_MEMORY_BYTES,
    MAX_EXEC_SECONDS,
    MAX_JOB_TASKS,
    ELF_MAGIC,
)


class TestD05AudienceWorkload(unittest.TestCase):
    def setUp(self):
        self.harness = AudienceWorkloadHarness(run_id="test-run-d05-m4")

    def test_valid_single_process_execution(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-01",
            "programs": [
                {
                    "id": "single-worker",
                    "path": "bin/calc",
                    "args": ["--compute", "42"],
                    "env": {"LANG": "C.UTF-8"},
                    "start": 0,
                    "spawn_tasks_count": 1,
                    "simulated_memory_bytes": 10 * 1024 * 1024,
                    "execution_duration_sec": 0.1,
                    "is_valid_elf": True,
                }
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "SUCCESS")
        self.assertEqual(len(res.pids_spawned), 1)
        self.assertEqual(res.pids_spawned, res.pids_reaped)
        self.assertTrue(res.bystanders_live)
        self.assertEqual(len(res.observed_events), 1)
        self.assertEqual(res.observed_events[0]["program_id"], "single-worker")

    def test_valid_multi_process_sequenced_and_concurrent(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-03",
            "programs": [
                # Stage 0: 2 concurrent programs
                {"id": "worker-0a", "path": "bin/worker_a", "args": ["--step", "init"], "env": {}, "start": 0, "spawn_tasks_count": 2},
                {"id": "worker-0b", "path": "bin/worker_b", "args": ["--step", "init"], "env": {}, "start": 0, "spawn_tasks_count": 2},
                # Stage 1: sequenced follow-up
                {"id": "worker-1", "path": "bin/worker_c", "args": ["--step", "aggregate"], "env": {}, "start": 1, "spawn_tasks_count": 1},
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "SUCCESS")
        self.assertEqual(len(res.pids_spawned), 5)
        self.assertEqual(res.pids_spawned, res.pids_reaped)
        self.assertTrue(res.bystanders_live)
        self.assertEqual(len(res.observed_events), 5)

    def test_refused_wrong_elf(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-02",
            "programs": [
                {"id": "bad-binary", "path": "bin/corrupt", "args": [], "env": {}, "start": 0, "is_valid_elf": False}
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "REFUSED_WRONG_ELF")
        self.assertEqual(len(res.pids_spawned), 0)
        self.assertTrue(res.bystanders_live)

    def test_refused_wrong_elf_content(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-02",
            "programs": [
                {"id": "bad-header", "path": "bin/corrupt", "args": [], "env": {}, "start": 0}
            ],
        }
        spec = AudienceProgramSpec(
            id="bad-header",
            path="bin/corrupt",
            args=[],
            env={},
            start=0,
            is_valid_elf=True,
            raw_content=b"NOT_AN_ELF_MAGIC_HEADER",
        )
        res = self.harness.execute_manifest(manifest, [spec])
        self.assertEqual(res.status, "REFUSED_WRONG_ELF")
        self.assertTrue(res.bystanders_live)

    def test_refused_oversized_input(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-02",
            "programs": [
                {"id": "oversized-input", "path": "bin/reader", "args": [], "env": {}, "start": 0}
            ],
        }
        spec = AudienceProgramSpec(
            id="oversized-input",
            path="bin/reader",
            args=[],
            env={},
            start=0,
            input_bytes=b"X" * (MAX_INPUT_BYTES + 1024),
        )
        res = self.harness.execute_manifest(manifest, [spec])
        self.assertEqual(res.status, "REFUSED_OVERSIZED_INPUT")
        self.assertTrue(res.bystanders_live)

    def test_terminated_fork_abuse(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-04",
            "programs": [
                {"id": "fork-bomb", "path": "bin/forker", "args": [], "env": {}, "start": 0, "spawn_tasks_count": 65}
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "TERMINATED_FORK_ABUSE")
        self.assertTrue(res.bystanders_live)

    def test_terminated_memory_abuse(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-05",
            "programs": [
                {
                    "id": "memory-hog",
                    "path": "bin/allocator",
                    "args": [],
                    "env": {},
                    "start": 0,
                    "simulated_memory_bytes": MAX_JOB_MEMORY_BYTES + 1024,
                }
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "TERMINATED_MEMORY_ABUSE")
        self.assertTrue(res.bystanders_live)

    def test_refused_path_escape(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-06",
            "programs": [
                {"id": "escape-path", "path": "bin/../../etc/passwd", "args": [], "env": {}, "start": 0}
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "REFUSED_PATH_ESCAPE")
        self.assertTrue(res.bystanders_live)

    def test_refused_host_mount(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-07",
            "programs": [
                {"id": "host-mount", "path": "/etc/shadow", "args": [], "env": {}, "start": 0}
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "REFUSED_HOST_MOUNT")
        self.assertTrue(res.bystanders_live)

    def test_terminated_timeout(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-08",
            "programs": [
                {"id": "sleeper", "path": "bin/sleep", "args": ["100"], "env": {}, "start": 0, "execution_duration_sec": 31.0}
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "TERMINATED_TIMEOUT")
        self.assertTrue(res.bystanders_live)

    def test_refused_forwarded_credentials(self):
        manifest = {
            "schema": "kargus.demo.workload.v2",
            "node": "node-09",
            "programs": [
                {
                    "id": "credential-leaker",
                    "path": "bin/leak",
                    "args": ["--key", "AKIA" + "1234567890ABCDEF"],
                    "env": {"AWS_SECRET_KEY": "secret-value"},
                    "start": 0,
                }
            ],
        }
        res = self.harness.execute_manifest(manifest)
        self.assertEqual(res.status, "REFUSED_FORWARDED_CREDENTIALS")
        self.assertTrue(res.bystanders_live)


if __name__ == "__main__":
    unittest.main()
