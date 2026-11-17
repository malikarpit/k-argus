// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#include "kargus/assess/local_v1_custody.hpp"
#include "blake3.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <filesystem>
#include <limits>
#include <sys/stat.h>
#include <unistd.h>

namespace kargus::assess {
std::optional<LocalV1Custody::Config> LocalV1Custody::directory_config(
    const std::string& directory, const std::string& boot) {
    // Boot syntax is independently checked again by each replay guard.
    if (directory.empty() || directory.front() != '/' || boot.size() != 36 ||
        !std::all_of(boot.begin(), boot.end(), [](char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '-';
        })) return std::nullopt;
    if (::mkdir(directory.c_str(), 0700) != 0 && errno != EEXIST) return std::nullopt;
    struct stat metadata{};
    if (::lstat(directory.c_str(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != ::geteuid() || (metadata.st_mode & 077) != 0) return std::nullopt;
    const std::string name = boot + ".archive";
    constexpr uint64_t budget = 16ULL * 1024 * 1024;
    uint64_t historical = 0; size_t files = 0;
    std::error_code error;
    const std::filesystem::directory_iterator entries(directory, error);
    if (error) return std::nullopt;
    for (const auto& entry : entries) {
        const auto leaf = entry.path().filename().string();
        if (++files > 128 || leaf.size() != 44 || !leaf.ends_with(".archive") ||
            !std::all_of(leaf.begin(), leaf.begin() + 36, [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == '-';
            }) || ::lstat(entry.path().c_str(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
            metadata.st_uid != ::geteuid() || metadata.st_nlink != 1 || (metadata.st_mode & 077) != 0 ||
            metadata.st_size < 0 || static_cast<uint64_t>(metadata.st_size) > budget) return std::nullopt;
        if (leaf != name) {
            historical += static_cast<uint64_t>(metadata.st_size);
            if (historical > budget) return std::nullopt;
        }
    }
    const auto remaining = (budget - historical) & ~uint64_t{7};
    if (remaining <= 65536 + 4096) return std::nullopt;
    return Config{{directory + "/" + name, remaining, LocalReplayGuard::capacity, 65536}, directory};
}

LocalV1Custody::LocalV1Custody(const Config& config, const std::string& boot,
                             uint64_t now, LocalReplayGuard& replay) : replay_(replay) {
    std::string error;
    if (!event_ids_.open(config.index_prefix + ".event-ids", boot, now, error) ||
        !sequences_.open(config.index_prefix + ".sequences", boot, now, error)) return;
    archive_ = std::make_unique<EvidenceArchive>(config.archive);
    if (archive_->status() != EvidenceArchive::Status::kOk ||
        archive_->recovery_status() != EvidenceArchive::Status::kOk ||
        event_ids_.stored_records() != archive_->live_records() ||
        sequences_.stored_records() != archive_->live_records()) return;
    ready_ = true;
}

LocalV1Custody::Result LocalV1Custody::admit(const LocalReplayIdentity& identity,
    uint64_t expiry, std::span<const uint8_t> verified_bytes, uint64_t now,
    std::string_view verified_signer) {
    if (!ready_) return {};
    uint64_t epoch = 0;
    if (identity.event_id.starts_with("ev1-")) {
        // The deployed v1 producer already signs its durable epoch into this
        // ID. Scope sequence refusal to that signer/session so a legitimate
        // producer restart can reset its sequence without losing replay state.
        const auto tail = identity.event_id.substr(4);
        if (verified_signer.size() != 32 || tail.size() < 35 ||
            tail.substr(0, 32) != verified_signer || tail[32] != '-')
            return {Outcome::Rejected, LocalReplayResult::REPLAYED, {}};
        const auto end = tail.find('-', 33);
        if (end == std::string_view::npos) return {Outcome::Rejected, LocalReplayResult::REPLAYED, {}};
        const auto parsed = std::from_chars(tail.data() + 33, tail.data() + end, epoch);
        if (parsed.ec != std::errc{} || parsed.ptr != tail.data() + end || epoch == 0)
            return {Outcome::Rejected, LocalReplayResult::REPLAYED, {}};
    }
    blake3_hasher hasher; blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, verified_signer.data(), verified_signer.size());
    std::array<uint8_t, 8> encoded_epoch{};
    for (size_t i = 0; i < encoded_epoch.size(); ++i) encoded_epoch[i] = static_cast<uint8_t>(epoch >> (8 * i));
    blake3_hasher_update(&hasher, encoded_epoch.data(), encoded_epoch.size());
    std::array<uint8_t, 32> digest{};
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    constexpr char hex[] = "0123456789abcdef";
    std::array<char, 64> sequence_namespace{};
    for (size_t i = 0; i < digest.size(); ++i) {
        sequence_namespace[2 * i] = hex[digest[i] >> 4];
        sequence_namespace[2 * i + 1] = hex[digest[i] & 15];
    }
    // These are private refusal-index keys, not process observations. Actual
    // signed process anchors remain unchanged in custody and assessment.
    // Event IDs are unique within a host boot; producer sequence is global
    // across processes/modalities within the verified signer/session epoch.
    const LocalReplayIdentity event{identity.boot_id, "local-v1-event-id", identity.event_id,
        1, 1, 1, 1, 1};
    const LocalReplayIdentity sequence{identity.boot_id, "local-v1-producer-sequence",
        std::string_view(sequence_namespace.data(), sequence_namespace.size()),
        1, 1, 1, identity.sequence, 1};
    constexpr auto permanent = std::numeric_limits<uint64_t>::max();
    for (const auto result : {replay_.inspect(identity, expiry, now),
                             event_ids_.inspect(event, permanent, now),
                             sequences_.inspect(sequence, permanent, now)}) {
        if (result == LocalReplayResult::UNAVAILABLE) { ready_ = false; return {}; }
        if (result != LocalReplayResult::ADMITTED) return {Outcome::Rejected, result, {}};
    }
    EvidenceArchive::Reservation pending;
    const auto prepared = archive_->prepare(verified_bytes, now, pending);
    if (prepared == EvidenceArchive::Status::kResourceLimit)
        return {Outcome::Rejected, LocalReplayResult::RESOURCE_LIMIT, {}};
    if (prepared != EvidenceArchive::Status::kOk) { ready_ = false; return {}; }
    // All ordinary refusals precede prepare. Locks and single-writer ownership
    // make preflight->consume race-free. A partial commit is UNKNOWN, never a
    // known rejection: retain the pending archive and stop publication/startup.
    if (event_ids_.admit(event, permanent, now) != LocalReplayResult::ADMITTED ||
        sequences_.admit(sequence, permanent, now) != LocalReplayResult::ADMITTED ||
        replay_.admit(identity, expiry, now) != LocalReplayResult::ADMITTED) {
        ready_ = false; return {};
    }
    EvidenceArchive::ArchiveRef reference;
    if (archive_->commit(pending, reference) != EvidenceArchive::Status::kOk) {
        ready_ = false; return {};
    }
    // Custody can outlive an interrupted volatile assessment. Consumed IDs
    // remain refused; this is not a graph-recovery or power-loss guarantee.
    return {Outcome::Admitted, LocalReplayResult::ADMITTED, reference};
}
} // namespace kargus::assess
