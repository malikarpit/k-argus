#include "kargus/assess/historical_verification.hpp"
#include "blake3.h"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace kargus::assess {
namespace {
constexpr std::array<uint8_t, 8> magic{'K','H','K','C','A','T','0','1'};
constexpr uint64_t header_bytes = 44, row_bytes = 76, checksum_bytes = 32;
template<class Range> bool any_byte(const Range& bytes) noexcept {
    return std::any_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b != 0; });
}
void put(uint8_t* dst, uint64_t value, size_t count) noexcept {
    for (size_t i = 0; i < count; ++i) dst[i] = static_cast<uint8_t>(value >> (8 * i));
}
uint64_t get(const uint8_t* src, size_t count) noexcept {
    uint64_t out = 0;
    for (size_t i = 0; i < count; ++i) out |= uint64_t{src[i]} << (8 * i);
    return out;
}
}

struct HistoricalVerificationCatalog::Impl {
    struct Entry {
        uint32_t offset{}, length{};
        Digest key{}, policy{};
        uint64_t verified_at{};
    };
    Config config;
    std::array<Entry, 32> entries{};
    std::unique_ptr<uint8_t[]> ids;
    uint32_t count{}, bytes{};
    explicit Impl(const Config& c) : config(c), ids(std::make_unique<uint8_t[]>(c.key_id_byte_capacity)) {}
    const Entry* find(std::string_view id) const noexcept {
        for (uint32_t i = 0; i < count; ++i) {
            const auto& e = entries[i];
            if (id.size() == e.length && std::memcmp(id.data(), ids.get() + e.offset, e.length) == 0) return &e;
        }
        return nullptr;
    }
    void reset() noexcept {
        entries.fill({});
        std::fill_n(ids.get(), bytes, 0);
        count = bytes = 0;
    }
};

HistoricalVerificationCatalog::HistoricalVerificationCatalog(const Config& c) {
    if (!any_byte(c.boot) || c.domain_capacity == 0 || c.domain_capacity > 32 ||
        c.key_id_byte_capacity == 0 || c.key_id_byte_capacity > 32 * ProtoDecoder::MAX_FRAME_SIZE)
        throw std::invalid_argument("invalid historical catalog capacity or boot");
    impl_ = std::make_unique<Impl>(c);
}
HistoricalVerificationCatalog::~HistoricalVerificationCatalog() = default;

HistoricalVerificationCatalog::Status HistoricalVerificationCatalog::remember(
    std::string_view id, const Digest& key, const Digest& policy, uint64_t now) {
    auto& p = *impl_;
    if (id.empty() || id.size() > ProtoDecoder::MAX_FRAME_SIZE || !any_byte(key) || !any_byte(policy) || now == 0)
        return Status::Invalid;
    if (const auto* e = p.find(id)) return e->key == key ? Status::AlreadyKnown : Status::Conflict;
    if (p.count == p.config.domain_capacity || id.size() > p.config.key_id_byte_capacity - p.bytes)
        return Status::ResourceLimit;
    auto& e = p.entries[p.count];
    e = {p.bytes, static_cast<uint32_t>(id.size()), key, policy, now};
    std::memcpy(p.ids.get() + p.bytes, id.data(), id.size());
    p.bytes += e.length;
    ++p.count;
    return Status::Ok;
}
bool HistoricalVerificationCatalog::find(std::string_view id, View& out) const noexcept {
    out = {};
    if (const auto* e = impl_->find(id)) {
        out = {std::string_view(reinterpret_cast<const char*>(impl_->ids.get() + e->offset), e->length),
            e->key, e->policy, e->verified_at};
        return true;
    }
    return false;
}
bool HistoricalVerificationCatalog::find_signer(const Digest& signer, View& out) const noexcept {
    out = {};
    const Impl::Entry* match = nullptr;
    for (uint32_t i = 0; i < impl_->count; ++i) {
        const auto& e = impl_->entries[i];
        blake3_hasher h; blake3_hasher_init(&h);
        blake3_hasher_update(&h, impl_->ids.get()+e.offset, e.length);
        Digest digest{}; blake3_hasher_finalize(&h, digest.data(), digest.size());
        if (digest != signer) continue;
        if (match) return false;
        match = &e;
    }
    if (!match) return false;
    return find(std::string_view(reinterpret_cast<const char*>(impl_->ids.get()+match->offset), match->length), out);
}
std::optional<VerifiedEvidence> HistoricalVerificationCatalog::verify_archived(
    std::span<const uint8_t> bytes, std::string_view expected_key) const {
    const auto* e = impl_->find(expected_key);
    if (!e || bytes.empty() || bytes.size() > ProtoDecoder::MAX_FRAME_SIZE) return std::nullopt;
    ProtoDecoder::TrustedEvidenceKeys historical;
    historical.emplace(expected_key, e->key);
    auto result = ProtoDecoder::parse_and_verify_evidence_object(bytes.data(), bytes.size(), historical);
    if (!result || result->get().verified_signer_key_id != expected_key) return std::nullopt;
    return result;
}
size_t HistoricalVerificationCatalog::allocated_bytes() const noexcept {
    return sizeof(*this) + sizeof(Impl) + impl_->config.key_id_byte_capacity;
}
uint32_t HistoricalVerificationCatalog::size() const noexcept { return impl_->count; }
uint64_t HistoricalVerificationCatalog::checkpoint_bytes() const noexcept {
    return header_bytes + checksum_bytes + row_bytes * impl_->count + impl_->bytes;
}
HistoricalVerificationCatalog::Status HistoricalVerificationCatalog::write_checkpoint(Write cb, void* context) const {
    if (!cb) return Status::Invalid;
    try {
        blake3_hasher h; blake3_hasher_init(&h);
        const auto emit = [&](std::span<const uint8_t> bytes) {
            if (!cb(context, bytes)) return false;
            blake3_hasher_update(&h, bytes.data(), bytes.size()); return true;
        };
        std::array<uint8_t, header_bytes> header{};
        std::copy(magic.begin(), magic.end(), header.begin()); put(header.data()+8, 1, 4);
        std::copy(impl_->config.boot.begin(), impl_->config.boot.end(), header.begin()+12);
        put(header.data()+28, impl_->config.domain_capacity, 4);
        put(header.data()+32, impl_->config.key_id_byte_capacity, 4);
        put(header.data()+36, impl_->count, 4); put(header.data()+40, impl_->bytes, 4);
        if (!emit(header)) return Status::Corrupt;
        for (uint32_t i = 0; i < impl_->count; ++i) {
            const auto& e = impl_->entries[i]; std::array<uint8_t, row_bytes> row{};
            put(row.data(), e.length, 4);
            std::copy(e.key.begin(), e.key.end(), row.begin()+4);
            std::copy(e.policy.begin(), e.policy.end(), row.begin()+36); put(row.data()+68, e.verified_at, 8);
            if (!emit(row) || !emit({impl_->ids.get()+e.offset, e.length})) return Status::Corrupt;
        }
        Digest digest{}; blake3_hasher_finalize(&h, digest.data(), digest.size());
        return cb(context, digest) ? Status::Ok : Status::Corrupt;
    } catch (...) { return Status::Corrupt; }
}
HistoricalVerificationCatalog::Status HistoricalVerificationCatalog::restore_checkpoint(
    Read cb, void* context, uint64_t exact_bytes, uint64_t now) {
    auto& p = *impl_;
    if (p.count != 0 || p.bytes != 0) return Status::NotPristine;
    if (!cb || now == 0) return Status::Invalid;
    const auto load = [&]() -> Status {
        if (exact_bytes < header_bytes + checksum_bytes ||
            exact_bytes > header_bytes + checksum_bytes + row_bytes * p.config.domain_capacity + p.config.key_id_byte_capacity)
            return Status::Corrupt;
        blake3_hasher h; blake3_hasher_init(&h);
        const auto take = [&](std::span<uint8_t> bytes) {
            if (!cb(context, bytes)) return false;
            blake3_hasher_update(&h, bytes.data(), bytes.size()); return true;
        };
        std::array<uint8_t, header_bytes> header{};
        if (!take(header) || !std::equal(magic.begin(), magic.end(), header.begin()) || get(header.data()+8, 4) != 1)
            return Status::Corrupt;
        if (!std::equal(p.config.boot.begin(), p.config.boot.end(), header.begin()+12)) return Status::WrongBoot;
        const auto count = get(header.data()+36, 4), bytes = get(header.data()+40, 4);
        if (get(header.data()+28, 4) != p.config.domain_capacity || get(header.data()+32, 4) != p.config.key_id_byte_capacity ||
            count > p.config.domain_capacity || bytes > p.config.key_id_byte_capacity ||
            exact_bytes != header_bytes + checksum_bytes + count * row_bytes + bytes) return Status::Corrupt;
        for (uint64_t i = 0; i < count; ++i) {
            std::array<uint8_t, row_bytes> row{};
            if (!take(row)) return Status::Corrupt;
            const auto length = get(row.data(), 4);
            if (length == 0 || length > ProtoDecoder::MAX_FRAME_SIZE || length > bytes - p.bytes) return Status::Corrupt;
            Digest key{}, policy{};
            std::copy_n(row.begin()+4, key.size(), key.begin()); std::copy_n(row.begin()+36, policy.size(), policy.begin());
            const auto verified_at = get(row.data()+68, 8);
            if (!any_byte(key) || !any_byte(policy) || verified_at == 0 || verified_at > now) return Status::Corrupt;
            if (!take({p.ids.get()+p.bytes, static_cast<size_t>(length)})) return Status::Corrupt;
            const std::string_view id(reinterpret_cast<const char*>(p.ids.get()+p.bytes), static_cast<size_t>(length));
            if (p.find(id)) return Status::Corrupt;
            p.entries[p.count++] = {p.bytes, static_cast<uint32_t>(length), key, policy, verified_at};
            p.bytes += static_cast<uint32_t>(length);
        }
        Digest expected{}, actual{};
        blake3_hasher_finalize(&h, actual.data(), actual.size());
        if (p.bytes != bytes || !cb(context, expected) || actual != expected) return Status::Corrupt;
        return Status::Ok;
    };
    Status status = Status::Corrupt;
    try { status = load(); } catch (...) { status = Status::Corrupt; }
    if (status != Status::Ok) p.reset();
    return status;
}
}  // namespace kargus::assess
