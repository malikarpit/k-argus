// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

/**
 * @file test_lockfree_queue.cpp
 * @brief High-contention concurrency and throughput test suite for LockFreeSpscQueue.
 *
 * Validates INV-P12-08, INV-P12-09, INV-P12-10, ADR-0002, and ADR-0006.
 */

#include <iostream>
#include <thread>
#include <atomic>
#include <chrono>
#include <vector>
#include <memory>
#include <cassert>
#include "kargus/assess/lockfree_queue.hpp"

static int g_tests_passed = 0;
static int g_tests_total = 0;

#define TEST_ASSERT(cond, msg) \
    do { \
        g_tests_total++; \
        if (!(cond)) { \
            std::cerr << "  [\033[31mFAIL\033[0m] " << msg << " (" << #cond << " at " << __FILE__ << ":" << __LINE__ << ")\n"; \
            return false; \
        } else { \
            std::cout << "  [\033[32mPASS\033[0m] " << msg << "\n"; \
            g_tests_passed++; \
        } \
    } while (0)

using namespace kargus::assess;

bool test_basic_fifo() {
    LockFreeSpscQueue<int, 16> queue;
    TEST_ASSERT(queue.empty(), "Initial queue is empty");
    TEST_ASSERT(queue.size() == 0, "Initial size is 0");

    // Negative check: pop on empty queue must return false (NEG-P13-20)
    int dummy = -999;
    TEST_ASSERT(!queue.pop(dummy), "Pop on empty queue returns false (NEG-P13-20)");
    TEST_ASSERT(dummy == -999, "Pop on empty queue does not mutate out parameter");

    for (int i = 0; i < 10; ++i) {
        TEST_ASSERT(queue.push(i), "Push element into queue");
    }

    TEST_ASSERT(!queue.empty(), "Queue is not empty after pushes");
    TEST_ASSERT(queue.size() == 10, "Queue size matches pushed count");

    for (int i = 0; i < 10; ++i) {
        int val = -1;
        TEST_ASSERT(queue.pop(val), "Pop element from queue");
        TEST_ASSERT(val == i, "Popped value matches FIFO order");
    }

    TEST_ASSERT(queue.empty(), "Queue is empty after draining");
    TEST_ASSERT(queue.size() == 0, "Drained size is 0");

    // Negative check: pop on drained empty queue must return false (NEG-P13-20)
    TEST_ASSERT(!queue.pop(dummy), "Pop on drained queue returns false (NEG-P13-20)");
    return true;
}

bool test_full_boundary_and_watermark() {
    constexpr size_t CAP = 16;
    LockFreeSpscQueue<uint32_t, CAP> queue;

    for (size_t i = 0; i < CAP; ++i) {
        TEST_ASSERT(queue.push(static_cast<uint32_t>(i)), "Push up to capacity");
    }

    TEST_ASSERT(queue.size() == CAP, "Queue is at full capacity");
    TEST_ASSERT(queue.is_watermark_breached(0.80), "Watermark 80% is breached when full");
    TEST_ASSERT(queue.is_near_capacity(), "Near capacity flag active");

    // Next push must fail gracefully
    TEST_ASSERT(!queue.push(999), "Push to full queue returns false (INV-P12-09)");

    // Drain one item, now push should succeed
    uint32_t val = 0;
    TEST_ASSERT(queue.pop(val), "Pop from full queue");
    TEST_ASSERT(val == 0, "Popped first item");
    TEST_ASSERT(queue.push(1000), "Push after pop succeeds");

    return true;
}

struct NonDefaultConstructible {
    int id;
    explicit NonDefaultConstructible(int x) : id(x) {}
    ~NonDefaultConstructible() = default;
    NonDefaultConstructible(const NonDefaultConstructible&) = default;
    NonDefaultConstructible& operator=(const NonDefaultConstructible&) = default;
    NonDefaultConstructible(NonDefaultConstructible&&) = default;
    NonDefaultConstructible& operator=(NonDefaultConstructible&&) = default;
};

bool test_non_default_constructible() {
    LockFreeSpscQueue<NonDefaultConstructible, 8> queue;
    TEST_ASSERT(queue.emplace(42), "Emplace non-default constructible object");
    TEST_ASSERT(queue.emplace(84), "Emplace second non-default constructible object");

    NonDefaultConstructible out(0);
    TEST_ASSERT(queue.pop(out), "Pop non-default constructible");
    TEST_ASSERT(out.id == 42, "Value matches emplaced argument");
    TEST_ASSERT(queue.pop(out), "Pop second");
    TEST_ASSERT(out.id == 84, "Second value matches");
    return true;
}

bool test_move_only_payloads() {
    LockFreeSpscQueue<std::unique_ptr<int>, 8> queue;
    TEST_ASSERT(queue.push(std::make_unique<int>(1234)), "Push unique_ptr");

    std::unique_ptr<int> res;
    TEST_ASSERT(queue.pop(res), "Pop unique_ptr");
    TEST_ASSERT(res && *res == 1234, "Move-only value recovered");
    return true;
}

bool test_burst_enqueue_dequeue() {
    constexpr size_t CAP = 64;
    LockFreeSpscQueue<uint32_t, CAP> queue;

    // Pop burst on empty queue returns 0 (NEG-P13-20)
    std::vector<uint32_t> empty_out(16);
    TEST_ASSERT(queue.pop_burst(empty_out.data(), 16) == 0, "pop_burst on empty queue returns 0 (NEG-P13-20)");
    TEST_ASSERT(queue.pop_burst(empty_out.data(), 0) == 0, "pop_burst with count=0 returns 0");
    TEST_ASSERT(queue.push_burst(empty_out.data(), 0) == 0, "push_burst with count=0 returns 0");

    std::vector<uint32_t> batch_in(32);
    for (uint32_t i = 0; i < 32; ++i) {
        batch_in[i] = i * 10;
    }

    // Push 32 items at once
    size_t pushed = queue.push_burst(batch_in.data(), batch_in.size());
    TEST_ASSERT(pushed == 32, "DPDK push_burst successfully enqueued 32 elements in one batch");
    TEST_ASSERT(queue.size() == 32, "Queue size matches burst count");

    // Pop 16 items
    std::vector<uint32_t> batch_out1(16);
    size_t popped1 = queue.pop_burst(batch_out1.data(), 16);
    TEST_ASSERT(popped1 == 16, "DPDK pop_burst dequeued 16 elements in first batch");
    for (size_t i = 0; i < 16; ++i) {
        TEST_ASSERT(batch_out1[i] == static_cast<uint32_t>(i * 10), "Batch out value matches");
    }

    // Pop remaining 16 items
    std::vector<uint32_t> batch_out2(16);
    size_t popped2 = queue.pop_burst(batch_out2.data(), 16);
    TEST_ASSERT(popped2 == 16, "DPDK pop_burst dequeued remaining 16 elements");
    for (size_t i = 0; i < 16; ++i) {
        TEST_ASSERT(batch_out2[i] == static_cast<uint32_t>((i + 16) * 10), "Second batch value matches");
    }

    TEST_ASSERT(queue.empty(), "Queue empty after burst drain");
    TEST_ASSERT(queue.pop_burst(empty_out.data(), 16) == 0, "pop_burst on drained queue returns 0 (NEG-P13-20)");
    return true;
}

bool test_high_contention_spsc_throughput() {
    constexpr size_t TOTAL_EVENTS = 500'000;
    constexpr size_t QUEUE_CAP = 4096;
    auto queue = std::make_unique<LockFreeSpscQueue<uint64_t, QUEUE_CAP>>();

    std::atomic<bool> start_signal{false};
    std::atomic<size_t> consumed_count{0};
    std::atomic<uint64_t> checksum{0};

    auto consumer_thread = std::thread([&]() {
        while (!start_signal.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }

        uint64_t val = 0;
        uint64_t local_sum = 0;
        size_t count = 0;

        while (count < TOTAL_EVENTS) {
            if (queue->pop(val)) {
                local_sum ^= val;
                count++;
            } else {
                std::this_thread::yield();
            }
        }

        consumed_count.store(count, std::memory_order_release);
        checksum.store(local_sum, std::memory_order_release);
    });

    auto start_time = std::chrono::steady_clock::now();
    start_signal.store(true, std::memory_order_release);

    uint64_t prod_sum = 0;
    for (uint64_t i = 0; i < TOTAL_EVENTS; ++i) {
        prod_sum ^= i;
        while (!queue->push(i)) {
            std::this_thread::yield();
        }
    }

    consumer_thread.join();
    auto end_time = std::chrono::steady_clock::now();

    auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(end_time - start_time).count();
    double elapsed_sec = static_cast<double>(elapsed_us) / 1'000'000.0;
    double throughput = static_cast<double>(TOTAL_EVENTS) / elapsed_sec;

    std::cout << "    [BENCHMARK] Transferred " << TOTAL_EVENTS << " events in "
              << elapsed_sec << "s -> " << static_cast<uint64_t>(throughput) << " events/sec\n";

    TEST_ASSERT(consumed_count.load() == TOTAL_EVENTS, "100% of events received without loss");
    TEST_ASSERT(checksum.load() == prod_sum, "Data integrity verified (xor checksum matches)");
    TEST_ASSERT(throughput >= 500'000.0, "Throughput meets or exceeds 500,000 events/sec (INV-P12-09)");

    return true;
}

int main() {
    std::cout << "=================================================================\n";
    std::cout << "▶ K-ARGUS C++20 LockFreeSpscQueue Test Suite (Phase ENG-15 / Day 16)\n";
    std::cout << "=================================================================\n";

    bool pass = true;
    pass &= test_basic_fifo();
    pass &= test_full_boundary_and_watermark();
    pass &= test_non_default_constructible();
    pass &= test_move_only_payloads();
    pass &= test_burst_enqueue_dequeue();
    pass &= test_high_contention_spsc_throughput();

    std::cout << "-----------------------------------------------------------------\n";
    std::cout << "Summary: " << g_tests_passed << "/" << g_tests_total << " tests passed\n";
    std::cout << "=================================================================\n";

    return pass ? 0 : 1;
}
