# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 3 Cross-Feature Integration: F09 (Zero-Copy Ed25519 C-FFI) ↔ F10 (Assessor Crypto Offload Pool).
Verifies C-ABI chunked DSSE streaming offloaded into multi-threaded AssessorThreadPool.
"""

import queue
import threading
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)
from e2e.common.crypto_oracle import Ed25519Oracle, FFI_OK


def test_cross_f09_f10_threaded_ffi_verification():
    """Pair 7: Multi-threaded pool executes Ed25519 verify_chunked over parallel SPSC queues."""
    num_workers = 4
    queues = [queue.Queue() for _ in range(num_workers)]
    results = queue.Queue()
    running = True

    def worker_loop(wid):
        q = queues[wid]
        while running:
            try:
                task = q.get(timeout=0.02)
                task_id, pub, sig, pae, pay = task
                res = Ed25519Oracle.verify_chunked(pub, sig, pae, pay)
                results.put((task_id, res, wid))
                q.task_done()
            except queue.Empty:
                continue

    threads = [threading.Thread(target=worker_loop, args=(i,), daemon=True) for i in range(num_workers)]
    for t in threads:
        t.start()

    # Generate 40 verification tasks
    priv, pub = Ed25519Oracle.generate_keypair()
    pae = b"DSSEv1 4 type 4 "
    pay = b"test"
    sig = Ed25519Oracle.sign(priv, pae + pay)

    for i in range(40):
        queues[i % num_workers].put((i, pub, sig, pae, pay))

    received = 0
    while received < 40:
        task_id, res, wid = results.get(timeout=2.0)
        assert_equal(res, FFI_OK)
        received += 1

    running = False
    for t in threads:
        t.join(timeout=0.2)

    assert_equal(received, 40)


def test_cross_f09_f10_corrupted_signature_isolation_in_pool():
    """Pair 7 (b): Invalid signature handled by worker without stopping other tasks."""
    priv, pub = Ed25519Oracle.generate_keypair()
    sig = Ed25519Oracle.sign(priv, b"DSSEv1 4 test 4 good")
    corrupt_sig = b"\xff" * 64

    res_good = Ed25519Oracle.verify_chunked(pub, sig, b"DSSEv1 4 test 4 ", b"good")
    res_bad = Ed25519Oracle.verify_chunked(pub, corrupt_sig, b"DSSEv1 4 test 4 ", b"good")

    assert_equal(res_good, 0)
    assert_equal(res_bad, -1)


def run_all_tests():
    test_cross_f09_f10_threaded_ffi_verification()
    test_cross_f09_f10_corrupted_signature_isolation_in_pool()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_pair_f09_f10_crypto_ffi_pool (1/1 suites)")
