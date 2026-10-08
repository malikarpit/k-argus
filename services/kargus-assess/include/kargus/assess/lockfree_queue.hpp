#pragma once

// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

/**
 * @file lockfree_queue.hpp
 * @brief Modern C++20 Wait-Free Single-Producer Single-Consumer (SPSC) Circular Queue.
 *
 * Implements hardware cache-line separation, Acquire-Release synchronization,
 * power-of-two bitwise indexing, and zero-allocation hot datapath.
 * Conforms to INV-P12-08, INV-P12-09, INV-P12-10, ADR-0002, and ADR-0006.
 */

#include <algorithm>
#include <atomic>
#include <array>
#include <cstddef>
#include <cstdint>
#include <new>
#include <type_traits>
#include <utility>

namespace kargus::assess {

#ifdef __cpp_lib_hardware_interference_size
    #if defined(__GNUC__) && !defined(__clang__)
        #pragma GCC diagnostic push
        #pragma GCC diagnostic ignored "-Winterference-size"
    #endif
    constexpr size_t HARDWARE_CACHE_LINE_SIZE = std::hardware_destructive_interference_size >= 64 ? std::hardware_destructive_interference_size : 64;
    #if defined(__GNUC__) && !defined(__clang__)
        #pragma GCC diagnostic pop
    #endif
#else
    constexpr size_t HARDWARE_CACHE_LINE_SIZE = 64;
#endif

/**
 * @brief High-performance wait-free Single-Producer Single-Consumer (SPSC) queue.
 *
 * @tparam T Element type stored in queue.
 * @tparam Capacity Power-of-two queue capacity.
 */
template <typename T, size_t Capacity>
class LockFreeSpscQueue {
    static_assert((Capacity & (Capacity - 1)) == 0, "Capacity must be a strict power of two (e.g. 1024, 4096).");
    static_assert(Capacity >= 2, "Capacity must be at least 2.");

public:
    LockFreeSpscQueue() = default;

    ~LockFreeSpscQueue() {
        size_t current_tail = consumer_.tail.load(std::memory_order_relaxed);
        const size_t current_head = producer_.head.load(std::memory_order_relaxed);
        while (current_tail != current_head) {
            T* ptr = reinterpret_cast<T*>(&slots_[current_tail & MASK].storage);
            ptr->~T();
            current_tail++;
        }
    }

    // Non-copyable, non-movable to ensure hardware reference stability
    LockFreeSpscQueue(const LockFreeSpscQueue&) = delete;
    LockFreeSpscQueue& operator=(const LockFreeSpscQueue&) = delete;
    LockFreeSpscQueue(LockFreeSpscQueue&&) = delete;
    LockFreeSpscQueue& operator=(LockFreeSpscQueue&&) = delete;

    /**
     * @brief Pushes an item into the queue in-place (Producer thread only).
     * @param args Arguments forwarded to element constructor.
     * @return true if successfully pushed; false if queue is full.
     */
    template <typename... Args>
    bool emplace(Args&&... args) noexcept(std::is_nothrow_constructible_v<T, Args...>) {
        const size_t current_head = producer_.head.load(std::memory_order_relaxed);
        
        // Check if queue is full using cached tail to avoid compulsory cache line read
        if (current_head - producer_.cached_tail >= Capacity) {
            producer_.cached_tail = consumer_.tail.load(std::memory_order_acquire);
            if (current_head - producer_.cached_tail >= Capacity) {
                return false; // Queue is genuinely full
            }
        }

        // Construct element directly in slot storage
        new (&slots_[current_head & MASK].storage) T(std::forward<Args>(args)...);

        // Publish updated head cursor with release semantics
        producer_.head.store(current_head + 1, std::memory_order_release);
        return true;
    }

    bool push(const T& item) noexcept(std::is_nothrow_copy_constructible_v<T>) {
        return emplace(item);
    }

    bool push(T&& item) noexcept(std::is_nothrow_move_constructible_v<T>) {
        return emplace(std::move(item));
    }

    /**
     * @brief DPDK-style batched burst enqueue API (INV-P12-09, ADR-0006).
     * Amortizes atomic release barrier over a batch of up to `count` items.
     * @param items Pointer to array of elements to push.
     * @param count Maximum number of elements to push.
     * @return Number of elements successfully pushed (0 <= pushed <= count).
     */
    size_t push_burst(const T* items, size_t count) noexcept(std::is_nothrow_copy_constructible_v<T>) {
        if (count == 0) return 0;
        const size_t current_head = producer_.head.load(std::memory_order_relaxed);
        size_t available = Capacity - (current_head - producer_.cached_tail);
        if (available < count) {
            producer_.cached_tail = consumer_.tail.load(std::memory_order_acquire);
            available = Capacity - (current_head - producer_.cached_tail);
            if (available == 0) return 0;
        }
        const size_t n = std::min(count, available);
        for (size_t i = 0; i < n; ++i) {
            new (&slots_[(current_head + i) & MASK].storage) T(items[i]);
        }
        producer_.head.store(current_head + n, std::memory_order_release);
        return n;
    }

    /**
     * @brief Pops an item from the queue (Consumer thread only).
     * @param out Reference receiving the popped element.
     * @return true if successfully popped; false if queue is empty.
     */
    bool pop(T& out) noexcept(std::is_nothrow_move_assignable_v<T>) {
        const size_t current_tail = consumer_.tail.load(std::memory_order_relaxed);

        // Check if queue is empty using cached head to avoid compulsory cache line read
        if (current_tail == consumer_.cached_head) {
            consumer_.cached_head = producer_.head.load(std::memory_order_acquire);
            if (current_tail == consumer_.cached_head) {
                return false; // Queue is genuinely empty
            }
        }

        // Move element out of storage slot
        T* ptr = reinterpret_cast<T*>(&slots_[current_tail & MASK].storage);
        out = std::move(*ptr);
        ptr->~T(); // Explicit destructor invocation

        // Publish updated tail cursor with release semantics
        consumer_.tail.store(current_tail + 1, std::memory_order_release);
        return true;
    }

    /**
     * @brief DPDK-style batched burst dequeue API (INV-P12-09, ADR-0006).
     * Amortizes atomic release barrier over a batch of up to `max_count` items.
     * @param out_items Array receiving dequeued elements.
     * @param max_count Maximum number of elements to dequeue.
     * @return Number of elements successfully dequeued (0 <= popped <= max_count).
     */
    size_t pop_burst(T* out_items, size_t max_count) noexcept(std::is_nothrow_move_assignable_v<T>) {
        if (max_count == 0) return 0;
        const size_t current_tail = consumer_.tail.load(std::memory_order_relaxed);
        size_t available = consumer_.cached_head - current_tail;
        if (available < max_count) {
            consumer_.cached_head = producer_.head.load(std::memory_order_acquire);
            available = consumer_.cached_head - current_tail;
            if (available == 0) return 0;
        }
        const size_t n = std::min(max_count, available);
        for (size_t i = 0; i < n; ++i) {
            T* ptr = reinterpret_cast<T*>(&slots_[(current_tail + i) & MASK].storage);
            out_items[i] = std::move(*ptr);
            ptr->~T();
        }
        consumer_.tail.store(current_tail + n, std::memory_order_release);
        return n;
    }

    [[nodiscard]] bool empty() const noexcept {
        return consumer_.tail.load(std::memory_order_relaxed) == producer_.head.load(std::memory_order_relaxed);
    }

    [[nodiscard]] size_t size() const noexcept {
        const size_t h = producer_.head.load(std::memory_order_relaxed);
        const size_t t = consumer_.tail.load(std::memory_order_relaxed);
        const size_t diff = h - t;
        return (diff <= Capacity) ? diff : 0;
    }

    [[nodiscard]] constexpr size_t capacity() const noexcept {
        return Capacity;
    }

    /**
     * @brief Flow control watermark API (INV-P12-09, ADR-0006).
     * @param threshold Occupancy ratio (default 0.80 = 80%).
     * @return true if occupancy is at or above threshold.
     */
    [[nodiscard]] bool is_watermark_breached(double threshold = 0.80) const noexcept {
        const size_t limit = static_cast<size_t>(Capacity * threshold);
        return size() >= limit;
    }

    [[nodiscard]] bool is_near_capacity() const noexcept {
        return is_watermark_breached(0.80);
    }

private:
    static constexpr size_t MASK = Capacity - 1;

    struct Slot {
        alignas(alignof(T)) std::byte storage[sizeof(T)];
    };

    // Producer state (Cache line 0, isolated from consumer)
    struct alignas(HARDWARE_CACHE_LINE_SIZE) ProducerSide {
        std::atomic<size_t> head{0};
        size_t cached_tail{0};
    } producer_;

    // Consumer state (Cache line 1, isolated from producer)
    struct alignas(HARDWARE_CACHE_LINE_SIZE) ConsumerSide {
        std::atomic<size_t> tail{0};
        size_t cached_head{0};
    } consumer_;

    // Storage arena (Cache line 2..N)
    alignas(HARDWARE_CACHE_LINE_SIZE) std::array<Slot, Capacity> slots_;
};

} // namespace kargus::assess
