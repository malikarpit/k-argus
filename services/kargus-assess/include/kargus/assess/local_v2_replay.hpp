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
    static constexpr size_t domains=32, recent=64, header_bytes=128, record_bytes=128;
    static constexpr size_t mapping_bytes=header_bytes+domains*recent*record_bytes;
    enum class Status { Prepared, AlreadyCommitted, Replayed, Conflict, Unknown, WrongBoot, Invalid, ResourceLimit, Unavailable };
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
