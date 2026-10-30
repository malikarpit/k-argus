// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <iostream>
#include <cmath>
#include <optional>
#include <span>

namespace kargus::assess {

/**
 * Typed CRDT operation status (F6).
 */
enum class CRDTStatus : uint8_t {
    Success = 0,
    CapacityExhausted = 1,
    InvalidReplicaId = 2,
    MalformedDot = 3
};

/**
 * Causal Dot d = (replica_id, sequence).
 * Uniquely identifies a single discrete causal mutation in Plane 2 (Problem 6 §7.4.3).
 */
struct CausalDot {
    std::string replica_id;
    uint64_t sequence{0};

    bool operator==(const CausalDot& other) const noexcept {
        return sequence == other.sequence && replica_id == other.replica_id;
    }

    bool operator!=(const CausalDot& other) const noexcept {
        return !(*this == other);
    }
};

struct CausalDotHash {
    size_t operator()(const CausalDot& dot) const noexcept {
        return std::hash<std::string>{}(dot.replica_id) ^ (std::hash<uint64_t>{}(dot.sequence) << 1);
    }
};

/**
 * Dotted Version Vector (DVV) representing causal history context D.
 */
class DottedVersionVector {
public:
    static constexpr size_t MAX_VECTOR_CLOCK_ENTRIES = 256;
    static constexpr size_t MAX_DETACHED_DOTS = 1024;

    DottedVersionVector() = default;

    /// Checks if dot d is causally dominated by this context: n <= V[replica] or d in detached_dots
    [[nodiscard]] bool contains(const CausalDot& dot) const noexcept;

    /// Adds a dot into the causal context, updating the vector clock contiguous frontier
    CRDTStatus add_dot(const CausalDot& dot);

    /// Computes context union D' = D1 \cup D2 (commutative, associative, idempotent)
    DottedVersionVector union_with(const DottedVersionVector& other, CRDTStatus* status = nullptr) const;

    [[nodiscard]] const std::unordered_map<std::string, uint64_t>& vector_clock() const noexcept {
        return vector_clock_;
    }

    [[nodiscard]] const std::unordered_set<CausalDot, CausalDotHash>& detached_dots() const noexcept {
        return detached_dots_;
    }

private:
    friend class EpistemicMultiValueRegister;

    std::unordered_map<std::string, uint64_t> vector_clock_;
    std::unordered_set<CausalDot, CausalDotHash> detached_dots_;
};

/**
 * Epistemic Projection Status (Problem 6 §7.4.3).
 */
enum class EpistemicStatus : uint8_t {
    RESOLVED = 0,             ///< Single undisputed assertion or unanimous consensus
    CONTESTED = 1,            ///< Concurrent competing assertions within sibling bound
    DEGRADED_UNRESOLVED = 2   ///< Sibling explosion bound exceeded (fail-closed trigger)
};

/**
 * Concurrent State Claim within Epistemic Multi-Value Register.
 */
struct StateClaim {
    std::string target_entity;
    std::string assertion;       ///< e.g. "MALICIOUS", "BENIGN", "SUSPICIOUS"
    double confidence{1.0};      ///< [0.0, 1.0]
    uint64_t timestamp_ns{0};    ///< Informational event time (NEVER used for Last-Write-Wins)
    CausalDot dot;

    bool operator==(const StateClaim& other) const noexcept {
        return dot == other.dot && target_entity == other.target_entity &&
               assertion == other.assertion;
    }
};

/**
 * Epistemic Multi-Value Register with Bounded Sibling Cardinality (delta-EMVR).
 * Implements join-semilattice operator (⊔_delta-EMVR) from Problem 6 §7.4.
 * 
 * Invariants Enforced:
 * - ADR-0019 / P6.1-06: Strict Ban on Last-Write-Wins (LWW).
 * - Sibling Cardinality bounded to K_MAX_SIBLINGS = 8.
 * - Quantified conflict mass m_conflict in [0, 1].
 * - Fail-closed shield triggered when m_conflict > 0.50 (blocking E4-E5 actuation).
 */
class EpistemicMultiValueRegister {
public:
    using CheckpointWrite = bool (*)(void*, std::span<const uint8_t>);
    using CheckpointRead = bool (*)(void*, std::span<uint8_t>);

    enum class CheckpointStatus : uint8_t {
        kOk,
        kInvalid,
        kCorrupt,
        kResourceLimit,
        kAllocationFailure,
    };

    static constexpr size_t K_MAX_SIBLINGS = 8;
    static constexpr double SHIELD_THRESHOLD = 0.50;
    static constexpr size_t MAX_VECTOR_CLOCK_ENTRIES = 256;
    static constexpr size_t MAX_DETACHED_DOTS = 1024;
    static constexpr size_t MAX_REPLICA_ID_BYTES = 128;
    static constexpr size_t MAX_ASSERTION_BYTES = 256;
    static constexpr size_t MAX_TARGET_BYTES = 512;

    EpistemicMultiValueRegister() = default;

    /// Injects a new local mutation, advancing the causal context
    CRDTStatus update(
        const std::string& target,
        const std::string& assertion,
        double confidence,
        uint64_t timestamp_ns,
        const std::string& replica_id,
        uint64_t sequence);

    /// Merges another replica state using semilattice operator (⊔_delta-EMVR)
    [[nodiscard]] EpistemicMultiValueRegister join(
        const EpistemicMultiValueRegister& other,
        CRDTStatus* status = nullptr) const;

    [[nodiscard]] const std::vector<StateClaim>& siblings() const noexcept { return siblings_; }
    [[nodiscard]] const DottedVersionVector& causal_context() const noexcept { return causal_context_; }
    [[nodiscard]] double conflict_mass() const noexcept { return conflict_mass_; }
    [[nodiscard]] EpistemicStatus status() const noexcept { return status_; }

    /// Encodes register state into protobuf wire format matching MeshCrdtSyncMessage (ADR-0019)
    [[nodiscard]] std::vector<uint8_t> to_proto_bytes(const std::string& message_id = "",
                                                      const std::string& sender_spiffe = "",
                                                      const std::string& recipient_spiffe = "",
                                                      uint64_t sequence_dot = 0,
                                                      uint64_t send_time_ns = 0) const;

    /// Reconstructs register state from protobuf wire format bytes
    [[nodiscard]] static std::optional<EpistemicMultiValueRegister> from_proto_bytes(const uint8_t* data, size_t len);

    /// Encodes exact receiver-private state; this format is not mesh wire data.
    [[nodiscard]] CheckpointStatus checkpoint_bytes(uint64_t encoded_limit,
                                                    uint64_t& bytes) const noexcept;
    [[nodiscard]] CheckpointStatus write_checkpoint(CheckpointWrite callback, void* context,
                                                    uint64_t encoded_limit) const;
    /// Imports exact private state only into a pristine, unpublished register.
    /// Any failure leaves this register semantically empty.
    [[nodiscard]] CheckpointStatus restore_checkpoint(CheckpointRead callback, void* context,
                                                      uint64_t exact_encoded_bytes,
                                                      uint64_t validated_now_boottime_ns);

    /// Returns true if acute contradiction requires fail-closed SAFE_HOLD (E0)
    [[nodiscard]] bool is_shield_triggered() const noexcept {
        return conflict_mass_ > SHIELD_THRESHOLD || status_ == EpistemicStatus::DEGRADED_UNRESOLVED;
    }

private:
    void recompute_conflict_mass();

    std::vector<StateClaim> siblings_;
    DottedVersionVector causal_context_;
    double conflict_mass_{0.0};
    EpistemicStatus status_{EpistemicStatus::RESOLVED};
};

} // namespace kargus::assess
