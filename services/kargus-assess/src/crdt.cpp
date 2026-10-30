// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/crdt.hpp"
#include <array>
#include <bit>
#include <limits>
#include <new>
#include <stdexcept>
#include <type_traits>

namespace kargus::assess {

bool DottedVersionVector::contains(const CausalDot& dot) const noexcept {
    auto it = vector_clock_.find(dot.replica_id);
    if (it != vector_clock_.end() && dot.sequence <= it->second) {
        return true;
    }
    return detached_dots_.find(dot) != detached_dots_.end();
}

CRDTStatus DottedVersionVector::add_dot(const CausalDot& dot) {
    if (dot.sequence == 0) return CRDTStatus::MalformedDot;
    if (dot.replica_id.empty() || dot.replica_id.size() > EpistemicMultiValueRegister::MAX_REPLICA_ID_BYTES) {
        return CRDTStatus::InvalidReplicaId;
    }

    auto it = vector_clock_.find(dot.replica_id);
    if (it == vector_clock_.end() && vector_clock_.size() >= MAX_VECTOR_CLOCK_ENTRIES) {
        return CRDTStatus::CapacityExhausted;
    }
    uint64_t current_seq = (it != vector_clock_.end()) ? it->second : 0;

    if (dot.sequence == current_seq + 1) {
        vector_clock_[dot.replica_id] = dot.sequence;
        // Absorb any contiguous detached dots
        while (true) {
            CausalDot next_dot{dot.replica_id, vector_clock_[dot.replica_id] + 1};
            auto d_it = detached_dots_.find(next_dot);
            if (d_it != detached_dots_.end()) {
                vector_clock_[dot.replica_id] = next_dot.sequence;
                detached_dots_.erase(d_it);
            } else {
                break;
            }
        }
    } else if (dot.sequence > current_seq + 1) {
        if (detached_dots_.size() >= MAX_DETACHED_DOTS) {
            return CRDTStatus::CapacityExhausted;
        }
        detached_dots_.insert(dot);
    }
    return CRDTStatus::Success;
}

DottedVersionVector DottedVersionVector::union_with(const DottedVersionVector& other, CRDTStatus* status) const {
    DottedVersionVector result;
    bool capacity_exhausted = false;

    // Merge contiguous vector clocks taking component-wise maximum
    for (const auto& [rep, seq] : vector_clock_) {
        if (result.vector_clock_.size() < MAX_VECTOR_CLOCK_ENTRIES) {
            result.vector_clock_[rep] = seq;
        } else {
            capacity_exhausted = true;
        }
    }
    for (const auto& [rep, seq] : other.vector_clock_) {
        auto it = result.vector_clock_.find(rep);
        if (it != result.vector_clock_.end()) {
            it->second = std::max(it->second, seq);
        } else if (result.vector_clock_.size() < MAX_VECTOR_CLOCK_ENTRIES) {
            result.vector_clock_[rep] = seq;
        } else {
            capacity_exhausted = true;
        }
    }

    // Merge detached dots that are not dominated by the merged vector clock
    for (const auto& dot : detached_dots_) {
        if (!result.contains(dot)) {
            if (result.detached_dots_.size() < MAX_DETACHED_DOTS) {
                result.detached_dots_.insert(dot);
            } else {
                capacity_exhausted = true;
            }
        }
    }
    for (const auto& dot : other.detached_dots_) {
        if (!result.contains(dot)) {
            if (result.detached_dots_.size() < MAX_DETACHED_DOTS) {
                result.detached_dots_.insert(dot);
            } else {
                capacity_exhausted = true;
            }
        }
    }

    if (status) {
        *status = capacity_exhausted ? CRDTStatus::CapacityExhausted : CRDTStatus::Success;
    }
    return result;
}

CRDTStatus EpistemicMultiValueRegister::update(
    const std::string& target,
    const std::string& assertion,
    double confidence,
    uint64_t timestamp_ns,
    const std::string& replica_id,
    uint64_t sequence) {

    if (replica_id.empty() || replica_id.size() > MAX_REPLICA_ID_BYTES) {
        status_ = EpistemicStatus::DEGRADED_UNRESOLVED;
        conflict_mass_ = 1.0;
        return CRDTStatus::InvalidReplicaId;
    }
    if (sequence == 0) {
        status_ = EpistemicStatus::DEGRADED_UNRESOLVED;
        conflict_mass_ = 1.0;
        return CRDTStatus::MalformedDot;
    }
    if (target.size() > MAX_TARGET_BYTES || assertion.size() > MAX_ASSERTION_BYTES) {
        status_ = EpistemicStatus::DEGRADED_UNRESOLVED;
        conflict_mass_ = 1.0;
        return CRDTStatus::CapacityExhausted;
    }

    CausalDot dot{replica_id, sequence};
    const CRDTStatus dot_status = causal_context_.add_dot(dot);
    if (dot_status != CRDTStatus::Success) {
        status_ = EpistemicStatus::DEGRADED_UNRESOLVED;
        conflict_mass_ = 1.0;
        return dot_status;
    }

    StateClaim new_claim{target, assertion, confidence, timestamp_ns, dot};

    // Filter out prior claims causally dominated by this replica's update
    std::vector<StateClaim> retained;
    for (const auto& c : siblings_) {
        if (c.dot.replica_id == replica_id && c.dot.sequence < sequence) {
            continue; // Dominated by new update from same replica
        }
        retained.push_back(c);
    }
    retained.push_back(std::move(new_claim));
    siblings_ = std::move(retained);

    recompute_conflict_mass();
    return CRDTStatus::Success;
}

EpistemicMultiValueRegister EpistemicMultiValueRegister::join(
    const EpistemicMultiValueRegister& other,
    CRDTStatus* status) const {

    EpistemicMultiValueRegister result;
    CRDTStatus union_status = CRDTStatus::Success;
    // 1. Union causal contexts
    result.causal_context_ = causal_context_.union_with(other.causal_context_, &union_status);
    if (union_status == CRDTStatus::CapacityExhausted) {
        result.status_ = EpistemicStatus::DEGRADED_UNRESOLVED;
        result.conflict_mass_ = 1.0;
        if (status) *status = CRDTStatus::CapacityExhausted;
        return result;
    }

    // 2. Filter causally dominated claims (Problem 6 §7.4.4)
    // S_1 claims survive if dot not in D_2 or present in S_2
    for (const auto& c : siblings_) {
        bool in_other_siblings = false;
        for (const auto& oc : other.siblings_) {
            if (c == oc) {
                in_other_siblings = true;
                break;
            }
        }
        if (!other.causal_context_.contains(c.dot) || in_other_siblings) {
            result.siblings_.push_back(c);
        }
    }

    // S_2 claims survive if dot not in D_1 and not already added
    for (const auto& oc : other.siblings_) {
        bool already_added = false;
        for (const auto& rc : result.siblings_) {
            if (oc == rc) {
                already_added = true;
                break;
            }
        }
        if (!already_added && !causal_context_.contains(oc.dot)) {
            result.siblings_.push_back(oc);
        }
    }

    // Canonical sorting of siblings to guarantee exact bitwise commutativity A \sqcup B == B \sqcup A
    std::sort(result.siblings_.begin(), result.siblings_.end(), [](const StateClaim& a, const StateClaim& b) {
        if (a.dot.replica_id != b.dot.replica_id) return a.dot.replica_id < b.dot.replica_id;
        if (a.dot.sequence != b.dot.sequence) return a.dot.sequence < b.dot.sequence;
        return a.assertion < b.assertion;
    });

    result.recompute_conflict_mass();
    if (status) *status = CRDTStatus::Success;
    return result;
}

void EpistemicMultiValueRegister::recompute_conflict_mass() {
    if (siblings_.empty()) {
        conflict_mass_ = 0.0;
        status_ = EpistemicStatus::RESOLVED;
        return;
    }

    // Sibling explosion defense (ADR-0019, Problem 6 §7.4.4 Case C)
    if (siblings_.size() > K_MAX_SIBLINGS) {
        siblings_.resize(K_MAX_SIBLINGS);
        conflict_mass_ = 1.0;
        status_ = EpistemicStatus::DEGRADED_UNRESOLVED;
        return;
    }

    if (siblings_.size() == 1) {
        conflict_mass_ = 0.0;
        status_ = EpistemicStatus::RESOLVED;
        return;
    }

    // Check for semantic consensus vs semantic contradiction
    std::unordered_set<std::string> distinct_assertions;
    for (const auto& c : siblings_) {
        distinct_assertions.insert(c.assertion);
    }

    if (distinct_assertions.size() == 1) {
        // Multi-witness unanimous agreement across independent peers
        conflict_mass_ = 0.0;
        status_ = EpistemicStatus::RESOLVED;
    } else {
        // Genuine epistemic contradiction (e.g. MALICIOUS vs BENIGN)
        // Conflict mass scales with distinct disagreement
        const double base_conflict = 0.50; // Minimum conflict on contradiction
        const double sibling_factor = static_cast<double>(siblings_.size() - 1) / static_cast<double>(K_MAX_SIBLINGS - 1);
        conflict_mass_ = std::min(1.0, base_conflict + 0.50 * sibling_factor);
        status_ = EpistemicStatus::CONTESTED;
    }
}

} // namespace kargus::assess

#include "blake3.h"
#include <cstring>

namespace kargus::assess {

namespace {

void write_varint(std::vector<uint8_t>& buf, uint64_t val) {
    while (val >= 0x80) {
        buf.push_back(static_cast<uint8_t>((val & 0x7F) | 0x80));
        val >>= 7;
    }
    buf.push_back(static_cast<uint8_t>(val & 0x7F));
}

void write_tag(std::vector<uint8_t>& buf, uint32_t field_num, uint32_t wire_type) {
    write_varint(buf, (static_cast<uint64_t>(field_num) << 3) | wire_type);
}

void write_string_field(std::vector<uint8_t>& buf, uint32_t field_num, const std::string& str) {
    if (str.empty()) return;
    write_tag(buf, field_num, 2);
    write_varint(buf, str.size());
    buf.insert(buf.end(), str.begin(), str.end());
}

void write_bytes_field(std::vector<uint8_t>& buf, uint32_t field_num, const std::vector<uint8_t>& bytes) {
    if (bytes.empty()) return;
    write_tag(buf, field_num, 2);
    write_varint(buf, bytes.size());
    buf.insert(buf.end(), bytes.begin(), bytes.end());
}

void write_uint64_field(std::vector<uint8_t>& buf, uint32_t field_num, uint64_t val) {
    if (val == 0) return;
    write_tag(buf, field_num, 0);
    write_varint(buf, val);
}

void write_double_field(std::vector<uint8_t>& buf, uint32_t field_num, double val) {
    write_tag(buf, field_num, 1);
    uint64_t bits = 0;
    std::memcpy(&bits, &val, sizeof(bits));
    for (int i = 0; i < 8; ++i) {
        buf.push_back(static_cast<uint8_t>((bits >> (i * 8)) & 0xFF));
    }
}

void write_submessage(std::vector<uint8_t>& buf, uint32_t field_num, const std::vector<uint8_t>& sub) {
    write_tag(buf, field_num, 2);
    write_varint(buf, sub.size());
    buf.insert(buf.end(), sub.begin(), sub.end());
}

bool read_varint(const uint8_t*& ptr, const uint8_t* end, uint64_t& val) {
    val = 0;
    for (unsigned int i = 0; i < 10 && ptr < end; ++i) {
        uint8_t b = *ptr++;
        val |= static_cast<uint64_t>(b & 0x7F) << (i * 7);
        if ((b & 0x80) == 0) return true;
    }
    return false;
}

bool read_tag(const uint8_t*& ptr, const uint8_t* end, uint32_t& field_num, uint32_t& wire_type) {
    uint64_t tag = 0;
    if (!read_varint(ptr, end, tag)) return false;
    field_num = static_cast<uint32_t>(tag >> 3);
    wire_type = static_cast<uint32_t>(tag & 0x07);
    return true;
}

bool read_length_delimited(const uint8_t*& ptr, const uint8_t* end, const uint8_t*& slice_ptr, size_t& slice_len) {
    uint64_t len = 0;
    if (!read_varint(ptr, end, len)) return false;
    if (static_cast<uint64_t>(end - ptr) < len) return false;
    slice_ptr = ptr;
    slice_len = static_cast<size_t>(len);
    ptr += len;
    return true;
}

bool skip_field(const uint8_t*& ptr, const uint8_t* end, uint32_t wire_type) {
    switch (wire_type) {
        case 0: { uint64_t v; return read_varint(ptr, end, v); }
        case 1: if (end - ptr < 8) return false; ptr += 8; return true;
        case 2: { const uint8_t* s; size_t l; return read_length_delimited(ptr, end, s, l); }
        case 5: if (end - ptr < 4) return false; ptr += 4; return true;
        default: return false;
    }
}

std::vector<uint8_t> encode_dot(const CausalDot& dot) {
    std::vector<uint8_t> buf;
    write_string_field(buf, 1, dot.replica_id);
    write_uint64_field(buf, 2, dot.sequence);
    return buf;
}

std::vector<uint8_t> encode_claim(const StateClaim& claim) {
    std::vector<uint8_t> buf;
    write_string_field(buf, 1, claim.target_entity);
    write_string_field(buf, 2, claim.assertion);
    write_double_field(buf, 3, claim.confidence);
    write_uint64_field(buf, 4, claim.timestamp_ns);
    auto dot_bytes = encode_dot(claim.dot);
    write_submessage(buf, 5, dot_bytes);
    return buf;
}

std::vector<uint8_t> encode_causal_context(const DottedVersionVector& ctx) {
    std::vector<uint8_t> buf;
    for (const auto& [rep, seq] : ctx.vector_clock()) {
        std::vector<uint8_t> entry_buf;
        write_string_field(entry_buf, 1, rep);
        write_uint64_field(entry_buf, 2, seq);
        write_submessage(buf, 1, entry_buf);
    }
    for (const auto& dot : ctx.detached_dots()) {
        auto dot_bytes = encode_dot(dot);
        write_submessage(buf, 2, dot_bytes);
    }
    return buf;
}

bool parse_dot(const uint8_t* ptr, size_t len, CausalDot& dot) {
    const uint8_t* end = ptr + len;
    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;
        if (tag == 1 && wire == 2) {
            const uint8_t* s; size_t sl;
            if (!read_length_delimited(ptr, end, s, sl)) return false;
            dot.replica_id.assign(reinterpret_cast<const char*>(s), sl);
        } else if (tag == 2 && wire == 0) {
            if (!read_varint(ptr, end, dot.sequence)) return false;
        } else {
            if (!skip_field(ptr, end, wire)) return false;
        }
    }
    return true;
}

bool parse_claim(const uint8_t* ptr, size_t len, StateClaim& claim) {
    const uint8_t* end = ptr + len;
    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;
        if (tag == 1 && wire == 2) {
            const uint8_t* s; size_t sl;
            if (!read_length_delimited(ptr, end, s, sl)) return false;
            claim.target_entity.assign(reinterpret_cast<const char*>(s), sl);
        } else if (tag == 2 && wire == 2) {
            const uint8_t* s; size_t sl;
            if (!read_length_delimited(ptr, end, s, sl)) return false;
            claim.assertion.assign(reinterpret_cast<const char*>(s), sl);
        } else if (tag == 3 && wire == 1) {
            if (end - ptr < 8) return false;
            uint64_t bits = 0;
            for (int i = 0; i < 8; ++i) bits |= static_cast<uint64_t>(ptr[i]) << (i * 8);
            ptr += 8;
            std::memcpy(&claim.confidence, &bits, sizeof(bits));
        } else if (tag == 4 && wire == 0) {
            if (!read_varint(ptr, end, claim.timestamp_ns)) return false;
        } else if (tag == 5 && wire == 2) {
            const uint8_t* s; size_t sl;
            if (!read_length_delimited(ptr, end, s, sl)) return false;
            if (!parse_dot(s, sl, claim.dot)) return false;
        } else {
            if (!skip_field(ptr, end, wire)) return false;
        }
    }
    return true;
}

bool parse_causal_context(const uint8_t* ptr, size_t len, DottedVersionVector& ctx) {
    const uint8_t* end = ptr + len;
    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;
        if (tag == 1 && wire == 2) { // map entry
            const uint8_t* entry_ptr; size_t entry_len;
            if (!read_length_delimited(ptr, end, entry_ptr, entry_len)) return false;
            const uint8_t* e_end = entry_ptr + entry_len;
            std::string rep;
            uint64_t seq = 0;
            while (entry_ptr < e_end) {
                uint32_t e_tag = 0, e_wire = 0;
                if (!read_tag(entry_ptr, e_end, e_tag, e_wire)) return false;
                if (e_tag == 1 && e_wire == 2) {
                    const uint8_t* s; size_t sl;
                    if (!read_length_delimited(entry_ptr, e_end, s, sl)) return false;
                    rep.assign(reinterpret_cast<const char*>(s), sl);
                } else if (e_tag == 2 && e_wire == 0) {
                    if (!read_varint(entry_ptr, e_end, seq)) return false;
                } else {
                    if (!skip_field(entry_ptr, e_end, e_wire)) return false;
                }
            }
            if (!rep.empty() && seq > 0) {
                for (uint64_t s = 1; s <= seq; ++s) {
                    if (ctx.add_dot(CausalDot{rep, s}) == CRDTStatus::CapacityExhausted) return false;
                }
            }
        } else if (tag == 2 && wire == 2) { // detached dot
            const uint8_t* s; size_t sl;
            if (!read_length_delimited(ptr, end, s, sl)) return false;
            CausalDot dot;
            if (!parse_dot(s, sl, dot)) return false;
            if (ctx.add_dot(dot) == CRDTStatus::CapacityExhausted) return false;
        } else {
            if (!skip_field(ptr, end, wire)) return false;
        }
    }
    return true;
}

} // namespace

std::vector<uint8_t> EpistemicMultiValueRegister::to_proto_bytes(
    const std::string& message_id,
    const std::string& sender_spiffe,
    const std::string& recipient_spiffe,
    uint64_t sequence_dot,
    uint64_t send_time_ns) const {

    std::vector<uint8_t> root;

    // 1. Header (tag 1)
    if (!message_id.empty() || !sender_spiffe.empty() || sequence_dot > 0) {
        std::vector<uint8_t> hdr_buf;
        write_string_field(hdr_buf, 1, message_id);
        write_string_field(hdr_buf, 2, sender_spiffe);
        write_string_field(hdr_buf, 3, recipient_spiffe);
        write_uint64_field(hdr_buf, 4, sequence_dot);
        write_uint64_field(hdr_buf, 5, send_time_ns);
        write_submessage(root, 1, hdr_buf);
    }

    // 2. Claims (tag 2, repeated)
    for (const auto& s : siblings_) {
        auto claim_bytes = encode_claim(s);
        write_submessage(root, 2, claim_bytes);
    }

    // 3. Causal context (tag 3)
    auto ctx_bytes = encode_causal_context(causal_context_);
    write_submessage(root, 3, ctx_bytes);

    // 4. Conflict mass (tag 4)
    write_double_field(root, 4, conflict_mass_);

    // 5. State digest (tag 5, 32 bytes BLAKE3)
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    for (const auto& s : siblings_) {
        blake3_hasher_update(&hasher, s.target_entity.data(), s.target_entity.size());
        blake3_hasher_update(&hasher, s.assertion.data(), s.assertion.size());
        blake3_hasher_update(&hasher, &s.confidence, sizeof(s.confidence));
        blake3_hasher_update(&hasher, &s.timestamp_ns, sizeof(s.timestamp_ns));
        blake3_hasher_update(&hasher, s.dot.replica_id.data(), s.dot.replica_id.size());
        blake3_hasher_update(&hasher, &s.dot.sequence, sizeof(s.dot.sequence));
    }
    std::vector<uint8_t> digest(32);
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    write_bytes_field(root, 5, digest);

    return root;
}

std::optional<EpistemicMultiValueRegister> EpistemicMultiValueRegister::from_proto_bytes(
    const uint8_t* data, size_t len) {

    if (data == nullptr || len == 0) return std::nullopt;

    EpistemicMultiValueRegister reg;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return std::nullopt;

        if (tag == 2 && wire == 2) { // claim
            const uint8_t* s; size_t sl;
            if (!read_length_delimited(ptr, end, s, sl)) return std::nullopt;
            StateClaim claim;
            if (!parse_claim(s, sl, claim)) return std::nullopt;
            reg.siblings_.push_back(std::move(claim));
        } else if (tag == 3 && wire == 2) { // causal context
            const uint8_t* s; size_t sl;
            if (!read_length_delimited(ptr, end, s, sl)) return std::nullopt;
            if (!parse_causal_context(s, sl, reg.causal_context_)) return std::nullopt;
        } else if (tag == 4 && wire == 1) { // conflict mass
            if (end - ptr < 8) return std::nullopt;
            uint64_t bits = 0;
            for (int i = 0; i < 8; ++i) bits |= static_cast<uint64_t>(ptr[i]) << (i * 8);
            ptr += 8;
            std::memcpy(&reg.conflict_mass_, &bits, sizeof(bits));
        } else {
            if (!skip_field(ptr, end, wire)) return std::nullopt;
        }
    }

    reg.recompute_conflict_mass();
    return reg;
}

} // namespace kargus::assess

namespace kargus::assess {

namespace {

constexpr std::array<uint8_t, 8> kRegisterCheckpointMagic{'K', 'A', 'R', 'G', 'C', 'R', 'D', '1'};
constexpr uint64_t kRegisterCheckpointVersion = 1;
constexpr uint64_t kRegisterCheckpointBaseBytes = 57 + 32;

bool add_bounded(uint64_t& total, uint64_t amount, uint64_t limit) noexcept {
    if (amount > UINT64_MAX - total || total + amount > limit) return false;
    total += amount;
    return true;
}

bool fits_size(uint64_t count, size_t item_size) noexcept {
    return item_size == 0 || count <= std::numeric_limits<size_t>::max() / item_size;
}

bool valid_status_mass(EpistemicStatus status, double mass, const std::vector<StateClaim>& claims) noexcept {
    if (!std::isfinite(mass) || mass < 0.0 || mass > 1.0) return false;
    if (status == EpistemicStatus::DEGRADED_UNRESOLVED) {
        return mass == 1.0 && claims.size() <= EpistemicMultiValueRegister::K_MAX_SIBLINGS;
    }
    if (claims.size() > EpistemicMultiValueRegister::K_MAX_SIBLINGS) return false;

    EpistemicStatus expected_status = EpistemicStatus::RESOLVED;
    double expected_mass = 0.0;
    if (claims.size() > 1) {
        bool disagreement = false;
        for (size_t i = 1; i < claims.size(); ++i) {
            if (claims[i].assertion != claims[0].assertion) {
                disagreement = true;
                break;
            }
        }
        if (disagreement) {
            expected_status = EpistemicStatus::CONTESTED;
            const double sibling_factor = static_cast<double>(claims.size() - 1) /
                static_cast<double>(EpistemicMultiValueRegister::K_MAX_SIBLINGS - 1);
            expected_mass = std::min(1.0, 0.50 + 0.50 * sibling_factor);
        }
    }
    return status == expected_status && mass == expected_mass;
}

bool valid_context(const DottedVersionVector& context) noexcept {
    for (const auto& [replica, sequence] : context.vector_clock()) {
        if (replica.empty() || sequence == 0) return false;
    }
    for (const auto& dot : context.detached_dots()) {
        if (dot.replica_id.empty() || dot.sequence == 0) return false;
        const auto it = context.vector_clock().find(dot.replica_id);
        if (it != context.vector_clock().end() && dot.sequence <= it->second) return false;
    }
    return true;
}

bool valid_claims(const std::vector<StateClaim>& claims, const DottedVersionVector& context,
                  uint64_t now, bool validate_time) noexcept {
    for (size_t i = 0; i < claims.size(); ++i) {
        const auto& claim = claims[i];
        if (!std::isfinite(claim.confidence) || claim.confidence < 0.0 || claim.confidence > 1.0 ||
            claim.dot.replica_id.empty() || claim.dot.sequence == 0 ||
            (validate_time && claim.timestamp_ns > now) || !context.contains(claim.dot)) {
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (claims[j].dot == claim.dot) return false;
        }
    }
    return true;
}

class RegisterCheckpointWriter {
public:
    RegisterCheckpointWriter(EpistemicMultiValueRegister::CheckpointWrite callback, void* context)
        : callback_(callback), context_(context) {
        blake3_hasher_init(&hasher_);
    }

    bool raw(std::span<const uint8_t> bytes) {
        try {
            if (!callback_(context_, bytes)) return false;
        } catch (...) {
            return false;
        }
        blake3_hasher_update(&hasher_, bytes.data(), bytes.size());
        return true;
    }

    bool u8(uint8_t value) {
        return raw(std::span<const uint8_t>(&value, 1));
    }

    bool u64(uint64_t value) {
        std::array<uint8_t, 8> bytes{};
        for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<uint8_t>(value >> (i * 8));
        return raw(bytes);
    }

    bool string(const std::string& value) {
        return u64(static_cast<uint64_t>(value.size())) &&
            raw(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(value.data()), value.size()));
    }

    bool finish() {
        std::array<uint8_t, 32> digest{};
        blake3_hasher_finalize(&hasher_, digest.data(), digest.size());
        try {
            return callback_(context_, digest);
        } catch (...) {
            return false;
        }
    }

private:
    EpistemicMultiValueRegister::CheckpointWrite callback_;
    void* context_;
    blake3_hasher hasher_{};
};

class RegisterCheckpointReader {
public:
    RegisterCheckpointReader(EpistemicMultiValueRegister::CheckpointRead callback, void* context,
                             uint64_t encoded_bytes)
        : callback_(callback), context_(context), payload_end_(encoded_bytes - 32) {
        blake3_hasher_init(&hasher_);
    }

    bool raw(std::span<uint8_t> bytes) {
        if (position_ > payload_end_ || bytes.size() > payload_end_ - position_) return false;
        try {
            if (!callback_(context_, bytes)) return false;
        } catch (...) {
            return false;
        }
        position_ += bytes.size();
        blake3_hasher_update(&hasher_, bytes.data(), bytes.size());
        return true;
    }

    bool u8(uint8_t& value) {
        return raw(std::span<uint8_t>(&value, 1));
    }

    bool u64(uint64_t& value) {
        std::array<uint8_t, 8> bytes{};
        if (!raw(bytes)) return false;
        value = 0;
        for (size_t i = 0; i < bytes.size(); ++i) value |= static_cast<uint64_t>(bytes[i]) << (i * 8);
        return true;
    }

    bool string(std::string& value) {
        uint64_t length = 0;
        if (!u64(length) || position_ > payload_end_ || length > payload_end_ - position_ ||
            length > std::numeric_limits<size_t>::max() || length > value.max_size()) {
            return false;
        }
        value.resize(static_cast<size_t>(length));
        return raw(std::span<uint8_t>(reinterpret_cast<uint8_t*>(value.data()), value.size()));
    }

    bool finish() {
        if (position_ != payload_end_) return false;
        std::array<uint8_t, 32> expected{};
        std::array<uint8_t, 32> actual{};
        try {
            if (!callback_(context_, expected)) return false;
        } catch (...) {
            return false;
        }
        blake3_hasher_finalize(&hasher_, actual.data(), actual.size());
        return std::equal(actual.begin(), actual.end(), expected.begin());
    }

    uint64_t payload_remaining() const noexcept {
        return payload_end_ - position_;
    }

private:
    EpistemicMultiValueRegister::CheckpointRead callback_;
    void* context_;
    uint64_t payload_end_;
    uint64_t position_{0};
    blake3_hasher hasher_{};
};

} // namespace

EpistemicMultiValueRegister::CheckpointStatus EpistemicMultiValueRegister::checkpoint_bytes(
    uint64_t encoded_limit, uint64_t& bytes) const noexcept {
    bytes = 0;
    if (siblings_.size() > K_MAX_SIBLINGS ||
        static_cast<uint8_t>(status_) > static_cast<uint8_t>(EpistemicStatus::DEGRADED_UNRESOLVED) ||
        !valid_status_mass(status_, conflict_mass_, siblings_) || !valid_context(causal_context_) ||
        !valid_claims(siblings_, causal_context_, 0, false)) {
        return CheckpointStatus::kInvalid;
    }

    uint64_t total = kRegisterCheckpointBaseBytes;
    if (total > encoded_limit) return CheckpointStatus::kResourceLimit;
    auto add = [&](uint64_t amount) { return add_bounded(total, amount, encoded_limit); };
    for (const auto& claim : siblings_) {
        if (claim.target_entity.size() > UINT64_MAX || claim.assertion.size() > UINT64_MAX ||
            claim.dot.replica_id.size() > UINT64_MAX || !add(48) ||
            !add(static_cast<uint64_t>(claim.target_entity.size())) ||
            !add(static_cast<uint64_t>(claim.assertion.size())) ||
            !add(static_cast<uint64_t>(claim.dot.replica_id.size()))) {
            return CheckpointStatus::kResourceLimit;
        }
    }
    for (const auto& [replica, sequence] : causal_context_.vector_clock()) {
        (void)sequence;
        if (replica.size() > UINT64_MAX || !add(16) || !add(static_cast<uint64_t>(replica.size()))) {
            return CheckpointStatus::kResourceLimit;
        }
    }
    for (const auto& dot : causal_context_.detached_dots()) {
        if (dot.replica_id.size() > UINT64_MAX || !add(16) || !add(static_cast<uint64_t>(dot.replica_id.size()))) {
            return CheckpointStatus::kResourceLimit;
        }
    }
    bytes = total;
    return CheckpointStatus::kOk;
}

EpistemicMultiValueRegister::CheckpointStatus EpistemicMultiValueRegister::write_checkpoint(
    CheckpointWrite callback, void* context, uint64_t encoded_limit) const {
    if (!callback) return CheckpointStatus::kInvalid;
    uint64_t encoded_bytes = 0;
    const auto sized = checkpoint_bytes(encoded_limit, encoded_bytes);
    if (sized != CheckpointStatus::kOk) return sized;

    try {
        using ClockMap = std::remove_cvref_t<decltype(causal_context_.vector_clock())>;
        std::vector<const typename ClockMap::value_type*> clocks;
        std::vector<const CausalDot*> detached;
        if (!fits_size(causal_context_.vector_clock().size(), sizeof(const typename ClockMap::value_type*)) ||
            !fits_size(causal_context_.detached_dots().size(), sizeof(const CausalDot*))) {
            return CheckpointStatus::kResourceLimit;
        }
        const uint64_t clock_scratch = static_cast<uint64_t>(causal_context_.vector_clock().size()) *
            sizeof(const typename ClockMap::value_type*);
        const uint64_t detached_scratch = static_cast<uint64_t>(causal_context_.detached_dots().size()) *
            sizeof(const CausalDot*);
        if (clock_scratch > UINT64_MAX - detached_scratch ||
            clock_scratch + detached_scratch > encoded_limit) {
            return CheckpointStatus::kResourceLimit;
        }
        clocks.reserve(causal_context_.vector_clock().size());
        detached.reserve(causal_context_.detached_dots().size());
        for (const auto& entry : causal_context_.vector_clock()) clocks.push_back(&entry);
        for (const auto& dot : causal_context_.detached_dots()) detached.push_back(&dot);
        std::sort(clocks.begin(), clocks.end(), [](const auto* a, const auto* b) {
            return a->first < b->first;
        });
        std::sort(detached.begin(), detached.end(), [](const auto* a, const auto* b) {
            if (a->replica_id != b->replica_id) return a->replica_id < b->replica_id;
            return a->sequence < b->sequence;
        });

        RegisterCheckpointWriter writer(callback, context);
        const uint8_t encoded_status = static_cast<uint8_t>(status_);
        if (!writer.raw(kRegisterCheckpointMagic) || !writer.u64(kRegisterCheckpointVersion) ||
            !writer.u64(encoded_bytes) || !writer.u64(static_cast<uint64_t>(siblings_.size())) ||
            !writer.u64(static_cast<uint64_t>(clocks.size())) ||
            !writer.u64(static_cast<uint64_t>(detached.size())) || !writer.u8(encoded_status) ||
            !writer.u64(std::bit_cast<uint64_t>(conflict_mass_))) {
            return CheckpointStatus::kCorrupt;
        }
        for (const auto& claim : siblings_) {
            if (!writer.string(claim.target_entity) || !writer.string(claim.assertion) ||
                !writer.u64(std::bit_cast<uint64_t>(claim.confidence)) ||
                !writer.u64(claim.timestamp_ns) || !writer.string(claim.dot.replica_id) ||
                !writer.u64(claim.dot.sequence)) {
                return CheckpointStatus::kCorrupt;
            }
        }
        for (const auto* entry : clocks) {
            if (!writer.string(entry->first) || !writer.u64(entry->second)) {
                return CheckpointStatus::kCorrupt;
            }
        }
        for (const auto* dot : detached) {
            if (!writer.string(dot->replica_id) || !writer.u64(dot->sequence)) {
                return CheckpointStatus::kCorrupt;
            }
        }
        return writer.finish() ? CheckpointStatus::kOk : CheckpointStatus::kCorrupt;
    } catch (const std::bad_alloc&) {
        return CheckpointStatus::kAllocationFailure;
    } catch (...) {
        return CheckpointStatus::kCorrupt;
    }
}

EpistemicMultiValueRegister::CheckpointStatus EpistemicMultiValueRegister::restore_checkpoint(
    CheckpointRead callback, void* context, uint64_t exact_encoded_bytes,
    uint64_t validated_now_boottime_ns) {
    const auto clear_semantic_state = [&]() noexcept {
        siblings_.clear();
        causal_context_.vector_clock_.clear();
        causal_context_.detached_dots_.clear();
        conflict_mass_ = 0.0;
        status_ = EpistemicStatus::RESOLVED;
    };
    const auto fail = [&](CheckpointStatus status) noexcept {
        clear_semantic_state();
        return status;
    };

    // A misuse attempt must not erase a live published register. The reset-on-
    // failure rule applies only after importing into a pristine destination.
    if (!siblings_.empty() || !causal_context_.vector_clock_.empty() ||
        !causal_context_.detached_dots_.empty() || conflict_mass_ != 0.0 ||
        status_ != EpistemicStatus::RESOLVED) {
        return CheckpointStatus::kInvalid;
    }
    if (!callback || exact_encoded_bytes < kRegisterCheckpointBaseBytes ||
        exact_encoded_bytes > std::numeric_limits<size_t>::max() || validated_now_boottime_ns == 0) {
        return fail(CheckpointStatus::kInvalid);
    }

    try {
        RegisterCheckpointReader reader(callback, context, exact_encoded_bytes);
        std::array<uint8_t, 8> magic{};
        uint64_t version = 0;
        uint64_t declared_bytes = 0;
        uint64_t claim_count = 0;
        uint64_t clock_count = 0;
        uint64_t detached_count = 0;
        uint8_t encoded_status = 0;
        uint64_t mass_bits = 0;
        if (!reader.raw(magic) || !reader.u64(version) || !reader.u64(declared_bytes) ||
            !reader.u64(claim_count) || !reader.u64(clock_count) || !reader.u64(detached_count) ||
            !reader.u8(encoded_status) || !reader.u64(mass_bits)) {
            return fail(CheckpointStatus::kCorrupt);
        }
        if (magic != kRegisterCheckpointMagic || version != kRegisterCheckpointVersion ||
            declared_bytes != exact_encoded_bytes ||
            encoded_status > static_cast<uint8_t>(EpistemicStatus::DEGRADED_UNRESOLVED)) {
            return fail(CheckpointStatus::kCorrupt);
        }
        if (claim_count > K_MAX_SIBLINGS) return fail(CheckpointStatus::kCorrupt);

        const uint64_t remaining = reader.payload_remaining();
        if (!fits_size(claim_count, sizeof(StateClaim)) ||
            !fits_size(clock_count, sizeof(std::pair<const std::string, uint64_t>)) ||
            !fits_size(detached_count, sizeof(CausalDot)) ||
            claim_count > remaining / 48 ||
            clock_count > remaining / 16 || detached_count > remaining / 16) {
            return fail(CheckpointStatus::kCorrupt);
        }
        const uint64_t min_claim_bytes = claim_count * 48;
        const uint64_t min_clock_bytes = clock_count * 16;
        const uint64_t min_detached_bytes = detached_count * 16;
        if (min_claim_bytes > remaining || min_clock_bytes > remaining - min_claim_bytes ||
            min_detached_bytes > remaining - min_claim_bytes - min_clock_bytes) {
            return fail(CheckpointStatus::kCorrupt);
        }

        EpistemicMultiValueRegister staged;
        staged.siblings_.reserve(static_cast<size_t>(claim_count));
        staged.causal_context_.vector_clock_.reserve(static_cast<size_t>(clock_count));
        staged.causal_context_.detached_dots_.reserve(static_cast<size_t>(detached_count));
        staged.status_ = static_cast<EpistemicStatus>(encoded_status);
        staged.conflict_mass_ = std::bit_cast<double>(mass_bits);

        for (uint64_t i = 0; i < claim_count; ++i) {
            StateClaim claim;
            uint64_t confidence_bits = 0;
            if (!reader.string(claim.target_entity) || !reader.string(claim.assertion) ||
                !reader.u64(confidence_bits) || !reader.u64(claim.timestamp_ns) ||
                !reader.string(claim.dot.replica_id) || !reader.u64(claim.dot.sequence)) {
                return fail(CheckpointStatus::kCorrupt);
            }
            claim.confidence = std::bit_cast<double>(confidence_bits);
            staged.siblings_.push_back(std::move(claim));
        }
        for (uint64_t i = 0; i < clock_count; ++i) {
            std::string replica;
            uint64_t sequence = 0;
            if (!reader.string(replica) || !reader.u64(sequence) || replica.empty() || sequence == 0 ||
                !staged.causal_context_.vector_clock_.emplace(std::move(replica), sequence).second) {
                return fail(CheckpointStatus::kCorrupt);
            }
        }
        for (uint64_t i = 0; i < detached_count; ++i) {
            CausalDot dot;
            if (!reader.string(dot.replica_id) || !reader.u64(dot.sequence) ||
                !staged.causal_context_.detached_dots_.insert(std::move(dot)).second) {
                return fail(CheckpointStatus::kCorrupt);
            }
        }
        if (!reader.finish() || !valid_context(staged.causal_context_) ||
            !valid_claims(staged.siblings_, staged.causal_context_, validated_now_boottime_ns, true) ||
            !valid_status_mass(staged.status_, staged.conflict_mass_, staged.siblings_)) {
            return fail(CheckpointStatus::kCorrupt);
        }

        siblings_.swap(staged.siblings_);
        causal_context_.vector_clock_.swap(staged.causal_context_.vector_clock_);
        causal_context_.detached_dots_.swap(staged.causal_context_.detached_dots_);
        conflict_mass_ = staged.conflict_mass_;
        status_ = staged.status_;
        return CheckpointStatus::kOk;
    } catch (const std::bad_alloc&) {
        return fail(CheckpointStatus::kAllocationFailure);
    } catch (const std::length_error&) {
        return fail(CheckpointStatus::kResourceLimit);
    } catch (...) {
        return fail(CheckpointStatus::kCorrupt);
    }
}

} // namespace kargus::assess
