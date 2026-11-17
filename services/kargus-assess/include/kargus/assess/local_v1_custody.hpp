// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#pragma once
#include "kargus/assess/evidence_archive.hpp"
#include "kargus/assess/local_replay.hpp"
#include <memory>
#include <optional>
#include <span>

namespace kargus::assess {

// ENG-04-B04/B05, D08/M1 and D09/M1. Private single-writer custody for
// already verified, fresh local-v1 envelopes. This class authenticates nothing
// and grants no assessment/actuation authority: the ingress owner supplies the
// exact verified bytes and their matching identity after semantic preflight.
// No reclaim/eviction is permitted. Bounds fail closed; historical bytes stay.
class LocalV1Custody {
public:
    struct Config { EvidenceArchive::Config archive; std::string index_prefix; };
    enum class Outcome { Admitted, Rejected, Unknown };
    struct Result {
        Outcome outcome{Outcome::Unknown};
        LocalReplayResult reason{LocalReplayResult::UNAVAILABLE};
        EvidenceArchive::ArchiveRef reference{};
    };
    // A distinct archive per boot preserves old bytes without comparing two
    // BOOTTIME domains. All historical archive files share one 16 MiB budget.
    static std::optional<Config> directory_config(const std::string& directory, const std::string& boot);
    LocalV1Custody(const Config& config, const std::string& boot, uint64_t now, LocalReplayGuard& replay);
    bool ready() const { return ready_; }
    Result admit(const LocalReplayIdentity& identity, uint64_t expiry,
                 std::span<const uint8_t> verified_bytes, uint64_t now,
                 std::string_view verified_signer = {});
    EvidenceArchive& archive() { return *archive_; }
private:
    LocalReplayGuard& replay_;
    LocalReplayGuard event_ids_, sequences_;
    std::unique_ptr<EvidenceArchive> archive_;
    bool ready_{false};
};
} // namespace kargus::assess
