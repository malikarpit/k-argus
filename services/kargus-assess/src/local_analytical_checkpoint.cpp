#include "kargus/assess/local_analytical_checkpoint.hpp"
#include "blake3.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <limits>
#include <memory>
#include <new>

namespace kargus::assess {
namespace {
using Codec = LocalAnalyticalCheckpoint;
using Status = Codec::Status;
using Register = EpistemicMultiValueRegister;
constexpr std::array<std::uint8_t, 8> kMagic{'K','A','L','C','T','X','0','1'};
constexpr std::uint64_t kBaseBytes = 92;  // 60-byte header plus BLAKE3 checksum.

bool add(std::uint64_t& total, std::uint64_t value, std::uint64_t limit) noexcept {
    if (total > limit || value > limit - total) return false;
    total += value;
    return true;
}
bool valid_config(const Codec::Config& config) noexcept {
    return config.encoded_byte_limit >= kBaseBytes &&
        config.encoded_byte_limit <= std::numeric_limits<std::size_t>::max() &&
        std::any_of(config.boot_id.begin(), config.boot_id.end(), [](auto byte) { return byte != 0; });
}
auto fields(const EvidenceItemView& item) {
    return std::array<const std::string*, 8>{&item.evidence_id, &item.target_entity_id,
        &item.causal_root_id, &item.source_sensor_id, &item.upstream_input_id,
        &item.host_identity, &item.administrative_domain_id, &item.signing_key_id};
}
auto fields(EvidenceItemView& item) {
    return std::array<std::string*, 8>{&item.evidence_id, &item.target_entity_id,
        &item.causal_root_id, &item.source_sensor_id, &item.upstream_input_id,
        &item.host_identity, &item.administrative_domain_id, &item.signing_key_id};
}
bool valid_item(const EvidenceItemView& item, const std::string& target) noexcept {
    const auto provenance = fields(item);
    return item.target_entity_id == target && item.occurred_at_ns != 0 &&
        std::isfinite(item.confidence) && item.confidence >= 0 && item.confidence <= 1 &&
        std::isfinite(item.trust_rating) && item.trust_rating >= 0 && item.trust_rating <= 1 &&
        std::all_of(provenance.begin(), provenance.end(), [](const auto* value) { return !value->empty(); });
}
Status convert(Register::CheckpointStatus status) noexcept {
    switch (status) {
        case Register::CheckpointStatus::kOk: return Status::kOk;
        case Register::CheckpointStatus::kInvalid: return Status::kInvalid;
        case Register::CheckpointStatus::kCorrupt: return Status::kCorrupt;
        case Register::CheckpointStatus::kResourceLimit: return Status::kResourceLimit;
        case Register::CheckpointStatus::kAllocationFailure: return Status::kAllocationFailure;
    }
    return Status::kCorrupt;
}

struct Order {
    using WindowRow = Codec::WindowMap::value_type;
    using RegisterRow = Codec::RegisterMap::value_type;
    std::unique_ptr<const WindowRow*[]> windows;
    std::unique_ptr<const RegisterRow*[]> registers;
    std::unique_ptr<const EvidenceItemView*[]> items;
    std::size_t item_count{};
    Status collect(const Codec::WindowMap& window_map, const Codec::RegisterMap& register_map) {
        std::size_t bytes{};
        if (Codec::sorted_reference_bytes(window_map, register_map, bytes) != Status::kOk)
            return Status::kResourceLimit;
        for (const auto& row : window_map) item_count += row.second.size();
        if (!window_map.empty()) windows = std::make_unique<const WindowRow*[]>(window_map.size());
        if (!register_map.empty()) registers = std::make_unique<const RegisterRow*[]>(register_map.size());
        if (item_count != 0) items = std::make_unique<const EvidenceItemView*[]>(item_count);
        std::size_t w{}, r{}, i{};
        for (const auto& row : window_map) {
            windows[w++] = &row;
            for (const auto& item : row.second) items[i++] = &item;
        }
        for (const auto& row : register_map) registers[r++] = &row;
        const auto by_key = [](const auto* left, const auto* right) { return left->first < right->first; };
        if (w > 1) std::sort(windows.get(), windows.get() + w, by_key);
        if (r > 1) std::sort(registers.get(), registers.get() + r, by_key);
        if (i > 1) {
            std::sort(items.get(), items.get() + i, [](const auto* left, const auto* right) {
                return left->evidence_id < right->evidence_id;
            });
            for (std::size_t n = 1; n < i; ++n)
                if (items[n - 1]->evidence_id == items[n]->evidence_id) return Status::kInvalid;
        }
        return Status::kOk;
    }
};

struct Writer {
    Codec::Write callback;
    void* context;
    std::uint64_t remaining;
    blake3_hasher hasher{};
    Writer(Codec::Write cb, void* ctx, std::uint64_t bytes)
        : callback(cb), context(ctx), remaining(bytes - 32) { blake3_hasher_init(&hasher); }
    bool raw(std::span<const std::uint8_t> bytes) {
        if (bytes.size() > remaining) return false;
        try { if (!callback(context, bytes)) return false; } catch (...) { return false; }
        blake3_hasher_update(&hasher, bytes.data(), bytes.size()); remaining -= bytes.size();
        return true;
    }
    bool number(std::uint64_t value, std::size_t width = 8) {
        std::array<std::uint8_t, 8> bytes{};
        for (std::size_t i = 0; i < width; ++i) bytes[i] = static_cast<std::uint8_t>(value >> (8 * i));
        return raw(std::span(bytes.data(), width));
    }
    bool string(const std::string& value) {
        return number(value.size()) && raw(std::span(reinterpret_cast<const std::uint8_t*>(value.data()), value.size()));
    }
    bool finish() {
        if (remaining != 0) return false;
        std::array<std::uint8_t, 32> digest{}; blake3_hasher_finalize(&hasher, digest.data(), digest.size());
        try { return callback(context, digest); } catch (...) { return false; }
    }
};
struct Reader {
    Codec::Read callback;
    void* context;
    std::uint64_t remaining;
    blake3_hasher hasher{};
    Reader(Codec::Read cb, void* ctx, std::uint64_t bytes)
        : callback(cb), context(ctx), remaining(bytes - 32) { blake3_hasher_init(&hasher); }
    bool raw(std::span<std::uint8_t> bytes) {
        if (bytes.size() > remaining) return false;
        try { if (!callback(context, bytes)) return false; } catch (...) { return false; }
        blake3_hasher_update(&hasher, bytes.data(), bytes.size()); remaining -= bytes.size();
        return true;
    }
    bool number(std::uint64_t& value, std::size_t width = 8) {
        std::array<std::uint8_t, 8> bytes{};
        if (!raw(std::span(bytes.data(), width))) return false;
        value = 0;
        for (std::size_t i = 0; i < width; ++i) value |= std::uint64_t(bytes[i]) << (8 * i);
        return true;
    }
    bool string(std::string& value) {
        std::uint64_t length{};
        if (!number(length) || length > remaining || length > value.max_size()) return false;
        value.resize(static_cast<std::size_t>(length));
        return raw(std::span(reinterpret_cast<std::uint8_t*>(value.data()), value.size()));
    }
    bool finish() {
        if (remaining != 0) return false;
        std::array<std::uint8_t, 32> expected{}, actual{};
        try { if (!callback(context, expected)) return false; } catch (...) { return false; }
        blake3_hasher_finalize(&hasher, actual.data(), actual.size()); return actual == expected;
    }
};
struct NestedWrite { Writer* writer; std::uint64_t remaining; };
bool nested_write(void* raw, std::span<const std::uint8_t> bytes) {
    auto& nested = *static_cast<NestedWrite*>(raw);
    if (bytes.size() > nested.remaining || !nested.writer->raw(bytes)) return false;
    nested.remaining -= bytes.size(); return true;
}
struct NestedRead { Reader* reader; std::uint64_t remaining; };
bool nested_read(void* raw, std::span<std::uint8_t> bytes) {
    auto& nested = *static_cast<NestedRead*>(raw);
    if (bytes.size() > nested.remaining || !nested.reader->raw(bytes)) return false;
    nested.remaining -= bytes.size(); return true;
}
}  // namespace

LocalAnalyticalCheckpoint::Status LocalAnalyticalCheckpoint::sorted_reference_bytes(
    const WindowMap& windows, const RegisterMap& registers, std::size_t& out) noexcept {
    out = 0; std::uint64_t count = windows.size();
    if (!add(count, registers.size(), SIZE_MAX)) return Status::kResourceLimit;
    for (const auto& row : windows) {
        if (row.second.size() > kWindowItemLimit || !add(count, row.second.size(), SIZE_MAX))
            return Status::kResourceLimit;
    }
    if (count > SIZE_MAX / sizeof(void*)) return Status::kResourceLimit;
    out = static_cast<std::size_t>(count) * sizeof(void*); return Status::kOk;
}

LocalAnalyticalCheckpoint::Status LocalAnalyticalCheckpoint::checkpoint_bytes(
    const Config& config, const WindowMap& windows, const RegisterMap& registers,
    std::uint64_t& out) noexcept {
    out = 0;
    if (!valid_config(config)) return Status::kInvalid;
    if (windows.size() > config.window_target_capacity || registers.size() > config.register_capacity)
        return Status::kResourceLimit;
    std::uint64_t total = kBaseBytes;
    const auto string = [&](const std::string& value) {
        return add(total, 8, config.encoded_byte_limit) && add(total, value.size(), config.encoded_byte_limit);
    };
    for (const auto& [key, items] : windows) {
        if (key.empty()) return Status::kInvalid;
        if (items.size() > kWindowItemLimit) return Status::kResourceLimit;
        if (!string(key) || !add(total, 8, config.encoded_byte_limit)) return Status::kResourceLimit;
        for (const auto& item : items) {
            if (!valid_item(item, key)) return Status::kInvalid;
            for (const auto* field : fields(item)) if (!string(*field)) return Status::kResourceLimit;
            if (!add(total, 25, config.encoded_byte_limit)) return Status::kResourceLimit;
        }
    }
    for (const auto& [key, reg] : registers) {
        if (key.empty()) return Status::kInvalid;
        for (const auto& claim : reg.siblings()) if (claim.target_entity != key) return Status::kInvalid;
        std::uint64_t bytes{}; const auto status = reg.checkpoint_bytes(config.encoded_byte_limit, bytes);
        if (status != Register::CheckpointStatus::kOk) return convert(status);
        if (!string(key) || !add(total, 8, config.encoded_byte_limit) ||
            !add(total, bytes, config.encoded_byte_limit)) return Status::kResourceLimit;
    }
    out = total; return Status::kOk;
}

LocalAnalyticalCheckpoint::Status LocalAnalyticalCheckpoint::write_checkpoint(
    const Config& config, const WindowMap& windows, const RegisterMap& registers,
    std::uint64_t now, Write callback, void* context) {
    if (!callback || now == 0) return Status::kInvalid;
    std::uint64_t bytes{}; const auto sized = checkpoint_bytes(config, windows, registers, bytes);
    if (sized != Status::kOk) return sized;
    for (const auto& row : windows) for (const auto& item : row.second)
        if (item.occurred_at_ns > now) return Status::kInvalid;
    for (const auto& row : registers) for (const auto& claim : row.second.siblings())
        if (claim.timestamp_ns > now) return Status::kInvalid;
    try {
        Order order; const auto ordered = order.collect(windows, registers);
        if (ordered != Status::kOk) return ordered;
        Writer writer(callback, context, bytes);
        if (!writer.raw(kMagic) || !writer.number(1, 4) || !writer.raw(config.boot_id) ||
            !writer.number(bytes) || !writer.number(now) || !writer.number(windows.size()) ||
            !writer.number(registers.size())) return Status::kCorrupt;
        for (std::size_t i = 0; i < windows.size(); ++i) {
            const auto& [key, items] = *order.windows[i];
            if (!writer.string(key) || !writer.number(items.size())) return Status::kCorrupt;
            for (const auto& item : items) {
                for (const auto* field : fields(item)) if (!writer.string(*field)) return Status::kCorrupt;
                if (!writer.number(item.occurred_at_ns) || !writer.number(std::bit_cast<std::uint64_t>(item.confidence)) ||
                    !writer.number(std::bit_cast<std::uint64_t>(item.trust_rating)) ||
                    !writer.number(item.is_malicious_claim ? 1 : 0, 1)) return Status::kCorrupt;
            }
        }
        for (std::size_t i = 0; i < registers.size(); ++i) {
            const auto& [key, reg] = *order.registers[i]; std::uint64_t length{};
            const auto status = reg.checkpoint_bytes(config.encoded_byte_limit, length);
            if (status != Register::CheckpointStatus::kOk) return convert(status);
            if (!writer.string(key) || !writer.number(length)) return Status::kCorrupt;
            NestedWrite nested{&writer, length};
            const auto written = reg.write_checkpoint(nested_write, &nested, length);
            if (written != Register::CheckpointStatus::kOk) return convert(written);
            if (nested.remaining != 0) return Status::kCorrupt;
        }
        return writer.finish() ? Status::kOk : Status::kCorrupt;
    } catch (const std::bad_alloc&) { return Status::kAllocationFailure; }
      catch (...) { return Status::kCorrupt; }
}

LocalAnalyticalCheckpoint::Status LocalAnalyticalCheckpoint::restore_checkpoint(
    const Config& config, WindowMap& windows, RegisterMap& registers, Read callback,
    void* context, std::uint64_t bytes, std::uint64_t now) {
    if (!valid_config(config) || !callback || now == 0 || !windows.empty() || !registers.empty() ||
        bytes < kBaseBytes) return Status::kInvalid;
    if (bytes > config.encoded_byte_limit) return Status::kResourceLimit;
    const auto fail = [&](Status status) { windows.clear(); registers.clear(); return status; };
    try {
        Reader reader(callback, context, bytes); std::array<std::uint8_t, 8> magic{};
        std::array<std::uint8_t, 16> boot_id{};
        std::uint64_t version{}, declared{}, snapshot{}, window_count{}, register_count{};
        if (!reader.raw(magic) || !reader.number(version, 4) || !reader.raw(boot_id) ||
            !reader.number(declared) || !reader.number(snapshot) || !reader.number(window_count) ||
            !reader.number(register_count)) return fail(Status::kCorrupt);
        if (magic != kMagic || version != 1 || declared != bytes || snapshot == 0 || snapshot > now)
            return fail(Status::kCorrupt);
        if (boot_id != config.boot_id) return fail(Status::kWrongBoot);
        if (window_count > config.window_target_capacity || register_count > config.register_capacity)
            return fail(Status::kResourceLimit);
        if (window_count > reader.remaining / 16 ||
            register_count > (reader.remaining - window_count * 16) / 16)
            return fail(Status::kCorrupt);
        windows.reserve(static_cast<std::size_t>(window_count));
        registers.reserve(static_cast<std::size_t>(register_count));
        for (std::uint64_t i = 0; i < window_count; ++i) {
            std::string key; std::uint64_t count{};
            if (!reader.string(key) || key.empty() || !reader.number(count) || count > kWindowItemLimit ||
                count > reader.remaining / 89) return fail(Status::kCorrupt);
            const auto [where, inserted] = windows.try_emplace(key);
            if (!inserted) return fail(Status::kCorrupt);
            auto& items = where->second; items.reserve(static_cast<std::size_t>(count));
            for (std::uint64_t j = 0; j < count; ++j) {
                EvidenceItemView item;
                for (auto* field : fields(item)) if (!reader.string(*field)) return fail(Status::kCorrupt);
                std::uint64_t confidence{}, trust{}, malicious{};
                if (!reader.number(item.occurred_at_ns) || !reader.number(confidence) ||
                    !reader.number(trust) || !reader.number(malicious, 1) || malicious > 1)
                    return fail(Status::kCorrupt);
                item.confidence = std::bit_cast<double>(confidence);
                item.trust_rating = std::bit_cast<double>(trust); item.is_malicious_claim = malicious != 0;
                if (!valid_item(item, key) || item.occurred_at_ns > snapshot) return fail(Status::kCorrupt);
                items.push_back(std::move(item));
            }
        }
        for (std::uint64_t i = 0; i < register_count; ++i) {
            std::string key; std::uint64_t length{};
            if (!reader.string(key) || key.empty() || !reader.number(length) || length > reader.remaining)
                return fail(Status::kCorrupt);
            Register reg; NestedRead nested{&reader, length};
            const auto status = reg.restore_checkpoint(nested_read, &nested, length, snapshot);
            if (status != Register::CheckpointStatus::kOk) return fail(convert(status));
            if (nested.remaining != 0) return fail(Status::kCorrupt);
            for (const auto& claim : reg.siblings()) if (claim.target_entity != key) return fail(Status::kCorrupt);
            if (!registers.emplace(std::move(key), std::move(reg)).second) return fail(Status::kCorrupt);
        }
        if (!reader.finish()) return fail(Status::kCorrupt);
        Order order; const auto ordered = order.collect(windows, registers);
        return ordered == Status::kOk ? Status::kOk : fail(ordered);
    } catch (const std::bad_alloc&) { return fail(Status::kAllocationFailure); }
      catch (...) { return fail(Status::kCorrupt); }
}
}  // namespace kargus::assess
