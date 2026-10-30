// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace kargus::assess {
// Ordered local v2 producer continuity, separate from legacy/mesh replay state.
// MAP_SHARED protects process restart only; power-loss durability is not claimed.
class LocalV2Replay {
public:
    using Digest = std::array<uint8_t,32>;
    // Analytical dot namespace for an already-verified local producer stream.
    // This verifies no signature, grants no trust and changes no replay state.
    static std::optional<std::string> producer_replica_id(std::string_view boot,
        std::string_view verified_signer_key_id, uint64_t producer_epoch);
    static constexpr size_t domains=32, recent=64, header_bytes=128, record_bytes=128;
    static constexpr size_t mapping_bytes=header_bytes+domains*recent*record_bytes;
    enum class InspectionStatus { Ok, Unavailable, Corrupt };
    struct Watermark {
        Digest signer{}, payload{};
        uint64_t epoch{}, sequence{}, generation{};
        uint32_t pending_records{};
        bool used{}, committed{};
        friend bool operator==(const Watermark&, const Watermark&) = default;
    };
    struct Snapshot {
        std::array<char,36> boot{};
        std::array<Watermark,domains> watermarks{};
        Digest mapping_digest{}, records_digest{};
        uint64_t validated_time_floor{};
        uint32_t used_domains{};
        bool history_incomplete{};
        friend bool operator==(const Snapshot&, const Snapshot&) = default;
    };
    // Cold recovery inspection only: no clock advance, identity consumption,
    // uncertainty clearing or storage writes. Output is cleared on refusal.
    InspectionStatus inspect(Snapshot& out) const noexcept;
    enum class Status { Prepared, AlreadyCommitted, Replayed, Conflict, Unknown, WrongBoot, Invalid, ResourceLimit, Unavailable };
    enum class ReceiptInspection { Committed, Pending, Conflict, NotRetained, Invalid, Unavailable, Corrupt };
    // Cold read-only cross-journal consistency check. No clock/replay mutation;
    // NotRetained does not establish either a new or a committed admission.
    ReceiptInspection inspect_receipt(const Digest& signer,uint64_t epoch,
        uint64_t sequence,const Digest& payload) const noexcept;

    class Ticket {
        friend class LocalV2Replay;
        size_t domain_{0},position_{0};uint64_t generation_{0};
    };
    struct Preparation { Status status;std::optional<Ticket> ticket;bool gap{false}; };
    LocalV2Replay()=default;
    ~LocalV2Replay();
    LocalV2Replay(const LocalV2Replay&)=delete;
    LocalV2Replay& operator=(const LocalV2Replay&)=delete;
    bool open(const std::string& path,const std::string& boot,uint64_t now,std::string& error);
    // Classify a retained retry without consuming a new replay identity. A null
    // result means new identity; graph/queue reservation must precede prepare.
    // Clock rollback still makes this process fail closed as in prepare().
    std::optional<Status> lookup(const Digest& signer, std::string_view boot,
        uint64_t epoch, uint64_t sequence, const Digest& payload, uint64_t now);
    Preparation prepare(const Digest& signer,std::string_view boot,uint64_t epoch,uint64_t sequence,const Digest& payload,uint64_t now);
    bool commit(const Ticket& ticket);
    [[nodiscard]] size_t pending_count() const;
    // Sticky for this boot: replay metadata cannot reconstruct lost receiving
    // state or turn an interrupted transaction into a completed assessment.
    void mark_history_uncertain();
    [[nodiscard]] bool history_uncertain() const;
private:
    struct Domain {bool used{false};Digest signer{};uint64_t epoch{0},sequence{0},generation{0};};
    int fd_{-1};uint8_t* mapping_{nullptr};bool ready_{false};uint64_t last_now_{0};std::string boot_;
    std::array<Domain,domains> state_{};
    uint8_t* record(size_t domain,size_t position) const;
};
} // namespace kargus::assess
