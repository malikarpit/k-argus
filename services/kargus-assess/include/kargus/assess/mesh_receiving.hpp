// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#pragma once
#include "kargus/assess/evidence_archive.hpp"
#include "kargus/assess/proto_decoder.hpp"
#include <vector>

namespace kargus::assess {
struct MeshReceiverTime {
    uint64_t monotonic_ns{},boottime_ns{};
    static std::optional<MeshReceiverTime> capture();
};
// Single-writer, bounded remote-only custody. Authenticate the gateway UID
// before calling receive. Accepted requests remain immutable historical work;
// no method treats remote timestamps as local or publishes assessment/effects.
class MeshReceivingStore {
public:
    struct Config { EvidenceArchive::Config archive;std::array<uint8_t,16> receiver_boot_id{}; };
    // One private persistent directory, with a 16 MiB aggregate archive budget
    // across boots (the existing mesh spool bound). Historical files are kept.
    static std::optional<Config> directory_config(const std::string& directory,
        const std::array<uint8_t,16>& boot);
    enum class Status { Ready,Invalid,WrongBoot,Unknown };
    explicit MeshReceivingStore(const Config& config);
    Status status() const noexcept { return status_; }
    MeshReceipt receive(std::span<const uint8_t> body,const RemoteEvidenceEnrollment& enrollment,MeshReceiverTime now);
    EvidenceArchive::Status read(const std::array<uint8_t,32>& work,std::span<uint8_t> output,size_t& written);
    size_t retained_count() const noexcept { return retained_count_; }
private:
    struct Entry { bool occupied{};std::array<uint8_t,32> work{};EvidenceArchive::ArchiveRef reference{}; };
    EvidenceArchive archive_;
    std::array<uint8_t,16> boot_{};
    std::vector<Entry> index_;
    std::vector<uint8_t> scratch_;
    size_t retained_count_{};
    Status status_{Status::Unknown};
    size_t find(const std::array<uint8_t,32>& work,bool& exists) const;
    static bool recover(void* context,const EvidenceArchive::RecordView& record);
};
} // namespace kargus::assess
