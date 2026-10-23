// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/crdt.hpp"

namespace kargus::assess {

bool DottedVersionVector::contains(const CausalDot& dot) const noexcept {
    auto it = vector_clock_.find(dot.replica_id);
    if (it != vector_clock_.end() && dot.sequence <= it->second) {
        return true;
    }
    return detached_dots_.find(dot) != detached_dots_.end();
}

void DottedVersionVector::add_dot(const CausalDot& dot) {
    if (dot.sequence == 0) return;

    auto it = vector_clock_.find(dot.replica_id);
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
        detached_dots_.insert(dot);
    }
}

DottedVersionVector DottedVersionVector::union_with(const DottedVersionVector& other) const {
    DottedVersionVector result;

    // Merge contiguous vector clocks taking component-wise maximum
    for (const auto& [rep, seq] : vector_clock_) {
        result.vector_clock_[rep] = seq;
    }
    for (const auto& [rep, seq] : other.vector_clock_) {
        result.vector_clock_[rep] = std::max(result.vector_clock_[rep], seq);
    }

    // Merge detached dots that are not dominated by the merged vector clock
    for (const auto& dot : detached_dots_) {
        if (!result.contains(dot)) {
            result.detached_dots_.insert(dot);
        }
    }
    for (const auto& dot : other.detached_dots_) {
        if (!result.contains(dot)) {
            result.detached_dots_.insert(dot);
        }
    }

    return result;
}

void EpistemicMultiValueRegister::update(
    const std::string& target,
    const std::string& assertion,
    double confidence,
    uint64_t timestamp_ns,
    const std::string& replica_id,
    uint64_t sequence) {

    CausalDot dot{replica_id, sequence};
    causal_context_.add_dot(dot);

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
}

EpistemicMultiValueRegister EpistemicMultiValueRegister::join(
    const EpistemicMultiValueRegister& other) const {

    EpistemicMultiValueRegister result;
    // 1. Union causal contexts
    result.causal_context_ = causal_context_.union_with(other.causal_context_);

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
                    ctx.add_dot(CausalDot{rep, s});
                }
            }
        } else if (tag == 2 && wire == 2) { // detached dot
            const uint8_t* s; size_t sl;
            if (!read_length_delimited(ptr, end, s, sl)) return false;
            CausalDot dot;
            if (!parse_dot(s, sl, dot)) return false;
            ctx.add_dot(dot);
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
