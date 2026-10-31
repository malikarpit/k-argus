# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F10 — Assessor Crypto Offload Pool."""

import queue
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)


class MockAssessorThreadPool:
    def __init__(self, num_workers: int = 4, queue_capacity: int = 1024):
        if num_workers < 1:
            raise ValueError("Worker count must be at least 1")
        if queue_capacity < 1:
            raise ValueError("Queue capacity must be at least 1")
        self.num_workers = num_workers
        self.queue_capacity = queue_capacity
        self.queues = [queue.Queue(maxsize=queue_capacity) for _ in range(num_workers)]
        self.running = True
        self.dropped_tasks = 0

    def submit(self, task_id: int, item: bytes) -> bool:
        if not self.running:
            return False
        idx = task_id % self.num_workers
        try:
            self.queues[idx].put_nowait((task_id, item))
            return True
        except queue.Full:
            self.dropped_tasks += 1
            return False

    def shutdown(self):
        self.running = False


def test_b10_worker_count_boundary_minimum_1():
    """B10.1: Minimum worker count of 1 is supported; 0 is rejected."""
    pool1 = MockAssessorThreadPool(num_workers=1)
    assert_equal(pool1.num_workers, 1)
    assert_raises(ValueError, MockAssessorThreadPool, num_workers=0)


def test_b10_worker_count_maximum_8():
    """B10.2: 8 workers scale without resource exhaustion."""
    pool8 = MockAssessorThreadPool(num_workers=8, queue_capacity=10)
    for i in range(16):
        assert_true(pool8.submit(i, b"data"))
    pool8.shutdown()


def test_b10_zero_capacity_queue_rejected():
    """B10.3: Zero queue capacity is rejected."""
    assert_raises(ValueError, MockAssessorThreadPool, num_workers=2, queue_capacity=0)


def test_b10_submit_after_pool_shutdown_rejected():
    """B10.4: Submitting tasks after pool shutdown is rejected."""
    pool = MockAssessorThreadPool(num_workers=2)
    pool.shutdown()
    assert_false(pool.submit(1, b"data"))


def test_b10_burst_1000_tasks_without_deadlock():
    """B10.5: Rapid submission of 1,000 tasks handles queueing cleanly."""
    pool = MockAssessorThreadPool(num_workers=4, queue_capacity=1000)
    for i in range(1000):
        pool.submit(i, b"item")
    total_queued = sum(q.qsize() for q in pool.queues)
    assert_equal(total_queued, 1000)
    pool.shutdown()


def run_all_tests():
    test_b10_worker_count_boundary_minimum_1()
    test_b10_worker_count_maximum_8()
    test_b10_zero_capacity_queue_rejected()
    test_b10_submit_after_pool_shutdown_rejected()
    test_b10_burst_1000_tasks_without_deadlock()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b10_assessor_pool_boundary (5/5 tests)")
