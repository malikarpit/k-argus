// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace kargus::assess {
inline constexpr size_t mesh_ingress_frame_bytes=65536;
inline constexpr size_t mesh_receipt_bytes=88;

// Unverified gateway context. All bytes are borrowed; authenticate the UDS UID,
// verify the original DSSE and retain the exact request before issuing custody.
// This type cannot express local corroboration or local action authority.
struct MeshIngressView {
    std::array<uint8_t,32> work_identity{};
    std::array<uint8_t,16> receiver_boot_id{};
    uint64_t receiver_arrival_monotonic_ns{};
    std::string_view transport_sender_spiffe_id,original_observer_id;
    std::span<const uint8_t> original_mesh_frame;
    static std::optional<MeshIngressView> decode(std::span<const uint8_t> body);
    std::optional<size_t> encoded_size() const;
    // Capacity and validity checks precede any mutation of output bytes.
    bool encode(std::span<uint8_t> output,size_t& written) const;
};
enum class MeshReceiptOutcome:uint8_t { Retained=1,AlreadyRetained=2,Rejected=3,Unknown=4 };
enum class MeshReceiptReason:uint8_t { None=0,Invalid=1,Unauthenticated=2,ResourceLimit=3,Unavailable=4 };
struct MeshReceipt {
    MeshReceiptOutcome outcome{MeshReceiptOutcome::Unknown};
    MeshReceiptReason reason{MeshReceiptReason::Unavailable};
    std::array<uint8_t,16> receiver_boot_id{};
    std::array<uint8_t,32> work_identity{},request_digest{};
    std::array<uint8_t,mesh_receipt_bytes> encode() const;
    static std::optional<MeshReceipt> decode(std::span<const uint8_t> raw);
    // Custody only, never live admission, assessment completion or effects.
    bool confirms_custody(const MeshIngressView& request,const std::array<uint8_t,32>& digest) const;
};
} // namespace kargus::assess
