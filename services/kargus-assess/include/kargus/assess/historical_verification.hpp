#pragma once

#include "kargus/assess/proto_decoder.hpp"
#include <memory>
#include <span>
#include <string_view>

namespace kargus::assess {
// Public verification material only. This never enrolls a current sender or
// proves a historical admission. The coordinator must bind admission facts
// separately; first enrollment policy is not every later admission's policy.
class HistoricalVerificationCatalog {
public:
    using Digest = std::array<uint8_t, 32>;
    using Write = bool (*)(void*, std::span<const uint8_t>);
    using Read = bool (*)(void*, std::span<uint8_t>);
    struct Config {
        std::array<uint8_t, 16> boot{};
        uint32_t domain_capacity{}, key_id_byte_capacity{};
    };
    enum class Status { Ok, AlreadyKnown, Conflict, ResourceLimit, Invalid, WrongBoot, Corrupt, NotPristine };
    struct View {
        std::string_view key_id;
        Digest public_key{}, first_policy{};
        uint64_t first_verified_boottime_ns{};
    };
    explicit HistoricalVerificationCatalog(const Config&);
    ~HistoricalVerificationCatalog();
    Status remember(std::string_view, const Digest& public_key,
        const Digest& enrollment_policy, uint64_t verified_boottime_ns);
    bool find(std::string_view, View&) const noexcept;
    bool find_signer(const Digest& signer_id, View&) const noexcept;
    // Cold historical signature/schema verification only. Never pass this
    // material to the current admission trust map or treat it as freshness.
    std::optional<VerifiedEvidence> verify_archived(std::span<const uint8_t>,
        std::string_view expected_key_id) const;
    size_t allocated_bytes() const noexcept;
    uint32_t size() const noexcept;
    uint64_t checkpoint_bytes() const noexcept;
    Status write_checkpoint(Write, void*) const;
    Status restore_checkpoint(Read, void*, uint64_t exact_bytes, uint64_t validated_now);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}  // namespace kargus::assess
