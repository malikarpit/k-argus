// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#include "kargus/assess/proto_decoder.hpp"
#include "blake3.h"
#include "kargus_crypto.h"
#include <openssl/evp.h>
#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>
#include <memory>
#include <string>

namespace kargus::assess {

namespace {

constexpr std::string_view v1_payload_type="application/vnd.kargus.observation.v1+proto";
constexpr std::string_view v2_payload_type="application/vnd.kargus.local-observation.v2+proto";
constexpr std::string_view origin_v2_payload_type="application/vnd.kargus.observation.v2+proto";
bool supported_payload_type(std::string_view type) { return type==v1_payload_type||type==v2_payload_type||type==origin_v2_payload_type; }

constexpr uint64_t kMaxSaneMonotonicTimestampNs = 10'000'000'000'000'000'000ULL; // ~317 years ceiling (SEC-FLOW-DATA-01)
constexpr uint64_t kMaxSynchronizedClockUncertaintyNs = 50'000'000;

bool read_varint(const uint8_t*& ptr, const uint8_t* end, uint64_t& val) {
    val = 0;
    for (unsigned int index = 0; index < 10 && ptr < end; ++index) {
        uint8_t byte = *ptr++;
        // A uint64 varint has at most one payload bit in its tenth byte.
        if (index == 9 && (byte & 0xFE) != 0) return false;
        val |= static_cast<uint64_t>(byte & 0x7F) << (index * 7);
        if ((byte & 0x80) == 0) {
            if (index > 0 && (byte & 0x7F) == 0) return false; // reject non-minimal encodings
            return true;
        }
    }
    return false;
}

bool read_tag(const uint8_t*& ptr, const uint8_t* end, uint32_t& tag, uint32_t& wire) {
    uint64_t tag_wire = 0;
    if (!read_varint(ptr, end, tag_wire)) return false;
    const uint64_t field_number = tag_wire >> 3;
    wire = static_cast<uint32_t>(tag_wire & 0x07);
    if (field_number == 0 || field_number > 536870911ULL) return false;
    if (wire != 0 && wire != 1 && wire != 2 && wire != 5) return false;
    tag = static_cast<uint32_t>(field_number);
    return true;
}

bool read_length_delimited(const uint8_t*& ptr, const uint8_t* end, const uint8_t*& slice_ptr, size_t& slice_len) {
    uint64_t len = 0;
    if (!read_varint(ptr, end, len)) {
        return false;
    }
    if (len > static_cast<size_t>(end - ptr)) {
        return false;
    }
    slice_ptr = ptr;
    slice_len = static_cast<size_t>(len);
    ptr += len;
    return true;
}

bool skip_field(uint32_t wire_type, const uint8_t*& ptr, const uint8_t* end) {
    switch (wire_type) {
        case 0: { // Varint
            uint64_t dummy = 0;
            return read_varint(ptr, end, dummy);
        }
        case 1: { // 64-bit
            if (static_cast<size_t>(end - ptr) < 8) return false;
            ptr += 8;
            return true;
        }
        case 2: { // Length-delimited
            uint64_t len = 0;
            if (!read_varint(ptr, end, len)) return false;
            if (len > static_cast<size_t>(end - ptr)) return false;
            ptr += len;
            return true;
        }
        case 5: { // 32-bit
            if (static_cast<size_t>(end - ptr) < 4) return false;
            ptr += 4;
            return true;
        }
        default:
            return false; // Unsupported/invalid wire type (e.g. deprecated groups)
    }
}

bool read_bounded_string(const uint8_t*& ptr, const uint8_t* end, std::string& out, size_t max_len) {
    const uint8_t* value = nullptr;
    size_t length = 0;
    if (!read_length_delimited(ptr, end, value, length) || length > max_len) return false;
    out.assign(reinterpret_cast<const char*>(value), length);
    return true;
}

bool is_utf8(const std::string& value) {
    if (value.find('\0') != std::string::npos) return false;
    const auto* bytes = reinterpret_cast<const uint8_t*>(value.data());
    size_t i = 0;
    while (i < value.size()) {
        const uint8_t first = bytes[i++];
        if (first <= 0x7f) continue;
        uint32_t codepoint = 0;
        size_t continuation_count = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            codepoint = first & 0x1f;
            continuation_count = 1;
        } else if (first >= 0xe0 && first <= 0xef) {
            codepoint = first & 0x0f;
            continuation_count = 2;
        } else if (first >= 0xf0 && first <= 0xf4) {
            codepoint = first & 0x07;
            continuation_count = 3;
        } else {
            return false;
        }
        if (continuation_count > value.size() - i) return false;
        for (size_t j = 0; j < continuation_count; ++j) {
            const uint8_t next = bytes[i++];
            if ((next & 0xc0) != 0x80) return false;
            codepoint = (codepoint << 6) | (next & 0x3f);
        }
        if ((continuation_count == 1 && codepoint < 0x80) ||
            (continuation_count == 2 && codepoint < 0x800) ||
            (continuation_count == 3 && codepoint < 0x10000) ||
            (codepoint >= 0xd800 && codepoint <= 0xdfff) || codepoint > 0x10ffff) {
            return false;
        }
    }
    return true;
}

bool is_lower_hex_key_id(const std::string& value) {
    return value.size() == 32 && std::all_of(value.begin(), value.end(), [](unsigned char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

bool is_canonical_nonzero_uuid(const std::string& value) {
    if (value.size() != 36) return false;
    bool nonzero = false;
    for (size_t i = 0; i < value.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') return false;
            continue;
        }
        const unsigned char ch = static_cast<unsigned char>(value[i]);
        const bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        if (!hex) return false;
        nonzero = nonzero || ch != '0';
    }
    return nonzero;
}

bool read_utf8_string(const uint8_t*& ptr, const uint8_t* end, std::string& out, size_t max_len);

bool parse_origin_timing_v2(const uint8_t* data,size_t len,ParsedOriginTimingV2& out) {
    if(data==nullptr||len==0||len>ProtoDecoder::MAX_FRAME_SIZE)return false;
    const uint8_t* ptr=data;const uint8_t* end=data+len;uint32_t last=0,seen=0;
    while(ptr<end) {
        uint32_t tag=0,wire=0;
        if(!read_tag(ptr,end,tag,wire)||tag<=last||tag>8)return false;
        last=tag;seen|=1u<<(tag-1);
        if(tag==1) {
            if(wire!=2||!read_utf8_string(ptr,end,out.origin_boot_uuid,36))return false;
        } else {
            uint64_t value=0;
            if(wire!=0||!read_varint(ptr,end,value))return false;
            if(tag==2) {
                if(value>std::numeric_limits<uint32_t>::max())return false;
                out.origin_clock_domain=static_cast<uint32_t>(value);
            } else if(tag==3) out.sample_origin_ns=value;
            else if(tag==4) out.sample_utc_ns=value;
            else if(tag==5) out.clock_uncertainty_ns=value;
            else if(tag==6) out.sample_span_ns=value;
            else if(tag==7) out.valid_until_utc_ns=value;
            else {
                if(value>std::numeric_limits<uint32_t>::max())return false;
                out.clock_quality=static_cast<uint32_t>(value);
            }
        }
    }
    if(seen!=0xff||!is_canonical_nonzero_uuid(out.origin_boot_uuid))return false;
    if((out.origin_clock_domain!=1&&out.origin_clock_domain!=2)||out.clock_quality!=1||
       (out.origin_clock_domain==0)||out.sample_origin_ns==0||out.sample_origin_ns>=kMaxSaneMonotonicTimestampNs||
       out.sample_utc_ns==0||out.sample_utc_ns>=kMaxSaneMonotonicTimestampNs||
       out.valid_until_utc_ns==0||out.valid_until_utc_ns>=kMaxSaneMonotonicTimestampNs||
       out.clock_uncertainty_ns>kMaxSynchronizedClockUncertaintyNs||out.sample_span_ns>out.sample_origin_ns||
       out.clock_uncertainty_ns>std::numeric_limits<uint64_t>::max()-out.sample_span_ns)return false;
    const uint64_t remaining=out.valid_until_utc_ns>out.sample_utc_ns
        ?out.valid_until_utc_ns-out.sample_utc_ns:0;
    if(remaining==0||remaining>std::numeric_limits<uint64_t>::max()-out.sample_origin_ns)return false;
    const uint64_t validity=out.sample_origin_ns+remaining;
    return validity>0&&validity<kMaxSaneMonotonicTimestampNs;
}

bool parse_observation_envelope_v2(const uint8_t* data,size_t len,ParsedObservationEnvelopeV2& out) {
    if(data==nullptr||len==0||len>ProtoDecoder::MAX_FRAME_SIZE)return false;
    const uint8_t* ptr=data;const uint8_t* end=data+len;uint32_t last=0,seen=0;
    while(ptr<end) {
        uint32_t tag=0,wire=0;
        if(!read_tag(ptr,end,tag,wire)||tag<=last||tag>4)return false;
        last=tag;seen|=1u<<(tag-1);
        if(tag==3||tag==4) {
            const uint8_t* value=nullptr;size_t value_len=0;
            if(wire!=2||!read_length_delimited(ptr,end,value,value_len)||value_len==0||
               value_len>ProtoDecoder::MAX_FRAME_SIZE)return false;
            if(tag==3) {
                out.observation_offset=static_cast<size_t>(value-data);
                out.observation_length=value_len;
            } else if(!parse_origin_timing_v2(value,value_len,out.timing))return false;
        } else {
            uint64_t value=0;
            if(wire!=0||!read_varint(ptr,end,value)||value>std::numeric_limits<uint32_t>::max())return false;
            if(tag==1)out.schema_version=static_cast<uint32_t>(value);
            else out.observation_encoding=static_cast<uint32_t>(value);
        }
    }
    if(seen!=0x0f||out.schema_version!=2||out.observation_length==0||
       (out.observation_encoding!=1&&out.observation_encoding!=3))return false;
    if(out.observation_encoding==3&&out.timing.origin_clock_domain!=2)return false;
    return true;
}

bool observation_matches_signed_timing(const ParsedEvidence& evidence) {
    if(!evidence.observation_envelope_v2)return true;
    const auto& binding=evidence.observation_envelope_v2->timing;
    std::string_view boot;uint64_t process_time=0,validity=0;
    if(evidence.exec_payload) {
        boot=evidence.exec_payload->host_boot_uuid;process_time=evidence.exec_payload->process_time_ns;
        validity=evidence.exec_payload->validity_time_ns;
    } else if(evidence.connect_payload) {
        boot=evidence.connect_payload->host_boot_uuid;process_time=evidence.connect_payload->process_time_ns;
        validity=evidence.connect_payload->validity_time_ns;
    } else if(evidence.file_payload) {
        boot=evidence.file_payload->host_boot_uuid;process_time=evidence.file_payload->process_time_ns;
        validity=evidence.file_payload->validity_time_ns;
    } else if(evidence.lifecycle_payload) {
        boot=evidence.lifecycle_payload->host_boot_uuid;process_time=evidence.lifecycle_payload->process_time_ns;
        validity=evidence.lifecycle_payload->validity_time_ns;
    } else if(evidence.mmap_payload) {
        boot=evidence.mmap_payload->host_boot_uuid;process_time=evidence.mmap_payload->process_time_ns;
        validity=evidence.mmap_payload->validity_time_ns;
    } else return false;
    if(boot!=binding.origin_boot_uuid||process_time==0||binding.sample_origin_ns<process_time||
       validity==0||binding.valid_until_utc_ns<=binding.sample_utc_ns)return false;
    const uint64_t remaining=binding.valid_until_utc_ns-binding.sample_utc_ns;
    if(remaining>std::numeric_limits<uint64_t>::max()-binding.sample_origin_ns)return false;
    return binding.sample_origin_ns+remaining==validity;
}

bool read_utf8_string(const uint8_t*& ptr, const uint8_t* end, std::string& out, size_t max_len) {
    return read_bounded_string(ptr, end, out, max_len) && is_utf8(out);
}

bool read_bounded_bytes(const uint8_t*& ptr, const uint8_t* end, std::vector<uint8_t>& out, size_t max_len) {
    const uint8_t* value = nullptr;
    size_t length = 0;
    if (!read_length_delimited(ptr, end, value, length) || length > max_len) return false;
    out.assign(value, value + length);
    return true;
}

void append_decimal(std::string& out, uint64_t value) {
    char buf[std::numeric_limits<uint64_t>::digits10 + 2];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec == std::errc{}) out.append(buf, result.ptr);
}

std::string extract_comm_from_path(const std::string& path) {
    if (path.empty()) return "unknown";
    auto last_slash = path.find_last_of('/');
    if (last_slash == std::string::npos) return path;
    if (last_slash + 1 < path.size()) {
        return path.substr(last_slash + 1);
    }
    return path;
}

} // namespace

bool ParsedEvidence::is_local_v2() const noexcept {
    return payload_type=="application/vnd.kargus.local-observation.v2+proto"||
        (observation_envelope_v2&&observation_envelope_v2->observation_encoding==3);
}

bool ParsedEvidence::has_local_boottime_binding() const noexcept {
    return !observation_envelope_v2||observation_envelope_v2->timing.origin_clock_domain==2;
}

std::span<const uint8_t> ParsedEvidence::original_observation_bytes() const noexcept {
    if(!observation_envelope_v2)return {};
    const auto& view=*observation_envelope_v2;
    if(view.observation_offset>raw_payload.size()||
       view.observation_length>raw_payload.size()-view.observation_offset)return {};
    return std::span<const uint8_t>(raw_payload).subspan(view.observation_offset,view.observation_length);
}

template <typename T>
bool ProtoDecoder::parse_temporal(const uint8_t* data, size_t len, T& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint8_t seen = 0;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        if (tag >= 1 && tag <= 6 && wire == 0) {
            const uint8_t bit = static_cast<uint8_t>(1u << (tag - 1));
            if ((seen & bit) != 0) return false;
            seen |= bit;
            uint64_t val = 0;
            if (!read_varint(ptr, end, val)) return false;
            switch (tag) {
                case 1:
                    if (val >= kMaxSaneMonotonicTimestampNs) return false;
                    out.event_time_ns = val;
                    break;
                case 2:
                    if (val >= kMaxSaneMonotonicTimestampNs) return false;
                    out.observed_time_ns = val;
                    break;
                case 3:
                    if (val >= kMaxSaneMonotonicTimestampNs) return false;
                    out.receive_time_ns = val;
                    break;
                case 4:
                    if (val >= kMaxSaneMonotonicTimestampNs) return false;
                    out.process_time_ns = val;
                    break;
                case 5:
                    if (val >= kMaxSaneMonotonicTimestampNs) return false;
                    out.validity_time_ns = val;
                    break;
                case 6:
                    if (val > std::numeric_limits<uint32_t>::max()) return false;
                    out.clock_dispersion_ns = static_cast<uint32_t>(val);
                    break;
                default: return false;
            }
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }
    constexpr uint8_t required = 0x1f; // t_e, t_o, t_r, t_p, t_v
    return (seen & required) == required && out.event_time_ns != 0 &&
           out.event_time_ns <= out.observed_time_ns &&
           out.observed_time_ns <= out.receive_time_ns &&
           out.receive_time_ns <= out.process_time_ns &&
           out.process_time_ns < out.validity_time_ns;
}

template bool ProtoDecoder::parse_temporal<ParsedProcessExec>(const uint8_t*, size_t, ParsedProcessExec&);
template bool ProtoDecoder::parse_temporal<ParsedSocketConnect>(const uint8_t*, size_t, ParsedSocketConnect&);
template bool ProtoDecoder::parse_temporal<ParsedFileOpen>(const uint8_t*, size_t, ParsedFileOpen&);

template <typename T>
bool ProtoDecoder::parse_process_anchor(const uint8_t* data, size_t len, T& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint8_t seen = 0;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        if (tag >= 1 && tag <= 5 &&
            ((tag <= 2 && wire == 2) || (tag >= 3 && wire == 0))) {
            const uint8_t bit = static_cast<uint8_t>(1u << (tag - 1));
            if ((seen & bit) != 0) return false;
            seen |= bit;
            if (tag == 1 || tag == 2) {
                std::string value;
                if (!read_utf8_string(ptr, end, value, 64)) return false;
                if (tag == 1) out.host_boot_uuid = std::move(value);
                else out.cgroup_uuid = std::move(value);
            } else {
                if (wire != 0) return false;
                uint64_t val = 0;
                if (!read_varint(ptr, end, val)) return false;
                if (tag == 3) {
                    if (val >= kMaxSaneMonotonicTimestampNs) return false;
                    out.birth_time_ns = val;
                } else if (tag == 4) {
                    if (val > std::numeric_limits<uint32_t>::max()) return false;
                    out.host_pid = static_cast<uint32_t>(val);
                } else out.mnt_ns_id = val;
            }
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }
    uint64_t cgroup_id = 0;
    const auto cgroup_result = std::from_chars(out.cgroup_uuid.data(),
        out.cgroup_uuid.data() + out.cgroup_uuid.size(), cgroup_id, 10);
    return seen == 0x1f && is_canonical_nonzero_uuid(out.host_boot_uuid) &&
           cgroup_result.ec == std::errc{} &&
           cgroup_result.ptr == out.cgroup_uuid.data() + out.cgroup_uuid.size() && cgroup_id != 0 &&
           out.birth_time_ns != 0 && out.host_pid != 0 && out.mnt_ns_id != 0;
}

template bool ProtoDecoder::parse_process_anchor<ParsedProcessExec>(const uint8_t*, size_t, ParsedProcessExec&);
template bool ProtoDecoder::parse_process_anchor<ParsedSocketConnect>(const uint8_t*, size_t, ParsedSocketConnect&);
template bool ProtoDecoder::parse_process_anchor<ParsedFileOpen>(const uint8_t*, size_t, ParsedFileOpen&);

bool ProtoDecoder::parse_parent_anchor(const uint8_t* data, size_t len, ParsedProcessExec& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint8_t seen = 0;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        if (tag >= 1 && tag <= 5 &&
            ((tag <= 2 && wire == 2) || (tag >= 3 && wire == 0))) {
            const uint8_t bit = static_cast<uint8_t>(1u << (tag - 1));
            if ((seen & bit) != 0) return false;
            seen |= bit;
            if (tag == 1 || tag == 2) {
                std::string value;
                if (!read_utf8_string(ptr, end, value, 64)) return false;
                if (tag == 1) out.parent_host_boot_uuid = std::move(value);
                else out.parent_cgroup_uuid = std::move(value);
            } else {
                if (wire != 0) return false;
                uint64_t val = 0;
                if (!read_varint(ptr, end, val)) return false;
                if (tag == 3) {
                    if (val >= kMaxSaneMonotonicTimestampNs) return false;
                    out.parent_birth_time_ns = val;
                } else if (tag == 4) {
                    if (val > std::numeric_limits<uint32_t>::max()) return false;
                    out.parent_host_pid = static_cast<uint32_t>(val);
                } else out.parent_mnt_ns_id = val;
            }
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }
    if (out.parent_host_pid > 0 && out.parent_pid == 0) {
        out.parent_pid = out.parent_host_pid;
    }
    out.has_parent_anchor = true;
    return true;
}

bool ProtoDecoder::parse_exec_event(const uint8_t* data, size_t len, ParsedProcessExec& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint16_t seen = 0;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        const bool known_field = (tag == 1 || tag == 2 || tag == 3 || tag == 6 || tag == 10) ? wire == 2 :
                                 ((tag == 4 || tag == 5 || tag == 7 || tag == 8 || tag == 9) ? wire == 0 : false);
        if (tag >= 1 && tag <= 10 && known_field) {
            const bool repeated_argv = tag == 3;
            const uint16_t bit = static_cast<uint16_t>(1u << (tag - 1));
            if (!repeated_argv && (seen & bit) != 0) return false;
            seen |= bit;
        }

        if (tag == 1 && wire == 2) { // anchor
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_process_anchor(s_ptr, s_len, out)) return false;
        } else if (tag == 2 && wire == 2) { // binary_path
            if (!read_utf8_string(ptr, end, out.binary_path, 4096) || out.binary_path.empty()) return false;
        } else if (tag == 3 && wire == 2) { // argv
            if (out.argv.size() >= 128) return false;
            std::string arg;
            if (!read_utf8_string(ptr, end, arg, 4096)) return false;
            out.argv.emplace_back(std::move(arg));
        } else if (tag == 4 && wire == 0) { // uid
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.uid = static_cast<uint32_t>(val);
        } else if (tag == 5 && wire == 0) { // gid
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.gid = static_cast<uint32_t>(val);
        } else if (tag == 6 && wire == 2) { // sha256_binary
            if (!read_bounded_bytes(ptr, end, out.sha256_digest, 32)) return false;
            if (!out.sha256_digest.empty() && out.sha256_digest.size() != 32) return false;
        } else if (tag == 7 && wire == 0) { // exec_flags
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.exec_flags = static_cast<uint32_t>(val);
            if ((out.exec_flags & (1u << 3)) != 0) {
                out.traversal_uncertainty = true;
            }
        } else if (tag == 8 && wire == 0) { // traversal_uncertainty
            uint64_t val = 0;
            if (!read_varint(ptr, end, val)) return false;
            out.traversal_uncertainty = (val != 0);
        } else if (tag == 9 && wire == 0) { // parent_pid
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.parent_pid = static_cast<uint32_t>(val);
        } else if (tag == 10 && wire == 2) { // parent_anchor
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_parent_anchor(s_ptr, s_len, out)) return false;
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }
    if ((seen & 0x03) != 0x03) return false; // anchor and binary path are mandatory
    return true;
}

bool ProtoDecoder::parse_connect_event(const uint8_t* data, size_t len, ParsedSocketConnect& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint8_t seen = 0;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        const bool known = (tag == 1 || tag == 3 || tag == 7) ? (wire == 2) :
                           ((tag == 2 || tag == 4 || tag == 5 || tag == 6) ? (wire == 0) : false);
        if (tag >= 1 && tag <= 7 && known) {
            const uint8_t bit = static_cast<uint8_t>(1u << (tag - 1));
            if ((seen & bit) != 0) return false;
            seen |= bit;
        }

        if (tag == 1 && wire == 2) { // anchor (ProcessAnchor)
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_process_anchor(s_ptr, s_len, out)) return false;
        } else if (tag == 2 && wire == 0) { // family
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > 65535) return false;
            out.family = static_cast<uint32_t>(val);
        } else if (tag == 3 && wire == 2) { // remote_ip
            if (!read_utf8_string(ptr, end, out.remote_ip, 128)) return false;
        } else if (tag == 4 && wire == 0) { // remote_port
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > 65535) return false;
            out.remote_port = static_cast<uint32_t>(val);
        } else if (tag == 5 && wire == 0) { // protocol
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > 255) return false;
            out.protocol = static_cast<uint32_t>(val);
        } else if (tag == 6 && wire == 0) { // connect_flags
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.connect_flags = static_cast<uint32_t>(val);
        } else if (tag == 7 && wire == 2) { // unix_path
            if (!read_utf8_string(ptr, end, out.unix_path, 256)) return false;
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }

    if ((seen & 0x01) == 0) return false; // Process anchor is required

    out.is_truncated = (out.connect_flags & 0x01) != 0;
    out.is_non_ip = (out.connect_flags & 0x02) != 0 || (out.family == 1);
    out.is_zero_endpoint = (out.connect_flags & 0x08) != 0 ||
        (!out.is_non_ip && out.unix_path.empty() && out.remote_port == 0 &&
         (out.remote_ip == "0.0.0.0" || out.remote_ip == "::" || out.remote_ip.empty()));

    return true;
}

bool ProtoDecoder::parse_file_event(const uint8_t* data, size_t len, ParsedFileOpen& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint8_t seen = 0;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        const bool known = (tag == 1 || tag == 2) ? (wire == 2) :
                           ((tag >= 3 && tag <= 7) ? (wire == 0) : false);
        if (tag >= 1 && tag <= 7 && known) {
            const uint8_t bit = static_cast<uint8_t>(1u << (tag - 1));
            if ((seen & bit) != 0) return false;
            seen |= bit;
        }

        if (tag == 1 && wire == 2) { // anchor (ProcessAnchor)
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_process_anchor(s_ptr, s_len, out)) return false;
        } else if (tag == 2 && wire == 2) { // file_path
            if (!read_utf8_string(ptr, end, out.file_path, 512)) return false;
        } else if (tag == 3 && wire == 0) { // open_flags
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.open_flags = static_cast<uint32_t>(val);
        } else if (tag == 4 && wire == 0) { // mode
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.mode = static_cast<uint32_t>(val);
        } else if (tag == 5 && wire == 0) { // inode
            if (!read_varint(ptr, end, out.inode)) return false;
        } else if (tag == 6 && wire == 0) { // device_id
            if (!read_varint(ptr, end, out.device_id)) return false;
        } else if (tag == 7 && wire == 0) { // file_flags
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.file_flags = static_cast<uint32_t>(val);
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }

    if ((seen & 0x01) == 0) return false; // Process anchor is required

    out.is_truncated = (out.file_flags & KARGUS_FILE_FLAG_PATH_TRUNCATED) != 0;
    out.is_deleted = (out.file_flags & KARGUS_FILE_FLAG_DELETED) != 0;
    out.is_anonymous = (out.file_flags & KARGUS_FILE_FLAG_ANONYMOUS) != 0;
    out.is_directory = (out.file_flags & KARGUS_FILE_FLAG_DIRECTORY) != 0;
    out.is_write_intent = (out.file_flags & KARGUS_FILE_FLAG_WRITE_INTENT) != 0 ||
        ((out.open_flags & 0x03) == 1) || /* O_WRONLY */
        ((out.open_flags & 0x03) == 2) || /* O_RDWR */
        ((out.open_flags & 0x40) != 0) || /* O_CREAT */
        ((out.open_flags & 0x200) != 0) || /* O_TRUNC */
        ((out.open_flags & 0x400) != 0);   /* O_APPEND */

    return true;
}

bool ProtoDecoder::parse_child_anchor(const uint8_t* data, size_t len, ParsedLifecycle& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        if (tag == 1 && wire == 2) { // host_boot_uuid
            if (!read_utf8_string(ptr, end, out.child_host_boot_uuid, 64)) return false;
        } else if (tag == 2 && wire == 2) { // cgroup_uuid
            if (!read_utf8_string(ptr, end, out.child_cgroup_uuid, 64)) return false;
        } else if (tag == 3 && wire == 0) { // pidfd_birth_nsec
            if (!read_varint(ptr, end, out.child_birth_time_ns)) return false;
        } else if (tag == 4 && wire == 0) { // host_pid
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.child_host_pid = static_cast<uint32_t>(val);
        } else if (tag == 5 && wire == 0) { // mnt_ns_id
            if (!read_varint(ptr, end, out.child_mnt_ns_id)) return false;
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }
    out.has_child_anchor = true;
    return true;
}

bool ProtoDecoder::parse_lifecycle_event(const uint8_t* data, size_t len, ParsedLifecycle& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint8_t seen = 0;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        if (tag >= 1 && tag <= 7) {
            const uint8_t bit = static_cast<uint8_t>(1u << (tag - 1));
            if ((seen & bit) != 0) return false;
            seen |= bit;
        }

        if (tag == 1 && wire == 2) { // anchor
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_process_anchor(s_ptr, s_len, out)) return false;
        } else if (tag == 2 && wire == 0) { // lifecycle_subtype
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.lifecycle_subtype = static_cast<uint32_t>(val);
        } else if (tag == 3 && wire == 0) { // child_pid
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.child_pid = static_cast<uint32_t>(val);
        } else if (tag == 4 && wire == 0) { // exit_code
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.exit_code = static_cast<uint32_t>(val);
        } else if (tag == 5 && wire == 0) { // new_uid
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.new_uid = static_cast<uint32_t>(val);
        } else if (tag == 6 && wire == 0) { // new_gid
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.new_gid = static_cast<uint32_t>(val);
        } else if (tag == 7 && wire == 2) { // child_anchor
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_child_anchor(s_ptr, s_len, out)) return false;
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }

    if ((seen & 0x01) == 0) return false; // Process anchor is required
    return true;
}

bool ProtoDecoder::parse_mmap_event(const uint8_t* data, size_t len, ParsedMmap& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint8_t seen = 0;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        const bool known = (tag == 1 || tag == 2) ? (wire == 2) :
                           ((tag >= 3 && tag <= 7) ? (wire == 0) : false);
        if (tag >= 1 && tag <= 7 && known) {
            const uint8_t bit = static_cast<uint8_t>(1u << (tag - 1));
            if ((seen & bit) != 0) return false;
            seen |= bit;
        }

        if (tag == 1 && wire == 2) { // anchor (ProcessAnchor)
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_process_anchor(s_ptr, s_len, out)) return false;
        } else if (tag == 2 && wire == 2) { // backing_path
            if (!read_utf8_string(ptr, end, out.backing_path, 4096)) return false;
        } else if (tag == 3 && wire == 0) { // prot
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.prot = static_cast<uint32_t>(val);
        } else if (tag == 4 && wire == 0) { // flags
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.flags = static_cast<uint32_t>(val);
        } else if (tag == 5 && wire == 0) { // mmap_flags
            uint64_t val = 0;
            if (!read_varint(ptr, end, val) || val > std::numeric_limits<uint32_t>::max()) return false;
            out.mmap_flags = static_cast<uint32_t>(val);
        } else if (tag == 6 && wire == 0) { // addr
            if (!read_varint(ptr, end, out.addr)) return false;
        } else if (tag == 7 && wire == 0) { // len
            if (!read_varint(ptr, end, out.len)) return false;
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }

    if ((seen & 0x01) == 0) return false; // Process anchor is required
    return true;
}

bool ProtoDecoder::parse_observation_event(const uint8_t* data, size_t len, ParsedEvidence& out) {
    if (data == nullptr || len == 0) return false;
    const uint8_t* ptr = data;
    const uint8_t* end = data + len;
    uint32_t seen = 0;
    bool exec_payload_seen = false;
    bool connect_payload_seen = false;
    bool file_payload_seen = false;
    bool lifecycle_payload_seen = false;
    bool mmap_payload_seen = false;

    std::string event_id;
    uint32_t syscall_type = 0;
    uint64_t kernel_sequence = 0;
    const uint8_t* temporal_ptr = nullptr;
    size_t temporal_len = 0;

    ParsedProcessExec exec_parsed;
    ParsedSocketConnect connect_parsed;
    ParsedFileOpen file_parsed;
    ParsedLifecycle lifecycle_parsed;
    ParsedMmap mmap_parsed;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return false;

        const bool known_field = (tag == 1 || tag == 2 || tag == 5 || tag == 6 || tag == 7 || tag == 8 || tag == 9) ? wire == 2 :
                                 ((tag == 3 || tag == 4) ? wire == 0 : false);
        if (tag >= 1 && tag <= 9 && known_field) {
            const bool is_payload = (tag == 5 || tag == 6 || tag == 7 || tag == 8 || tag == 9);
            const uint32_t bit = (1u << (tag - 1));
            if (!is_payload && (seen & bit) != 0) return false;
            seen |= bit;
        }

        if (tag == 1 && wire == 2) { // event_id
            if (!read_utf8_string(ptr, end, event_id, 256) || event_id.empty()) return false;
        } else if (tag == 2 && wire == 2) { // temporal
            if (!read_length_delimited(ptr, end, temporal_ptr, temporal_len)) return false;
        } else if (tag == 3 && wire == 0) { // syscall_type
            uint64_t value = 0;
            if (!read_varint(ptr, end, value) || value > 5) return false;
            syscall_type = static_cast<uint32_t>(value);
        } else if (tag == 4 && wire == 0) { // kernel_sequence
            if (!read_varint(ptr, end, kernel_sequence)) return false;
        } else if (tag == 5 && wire == 2) { // exec (ProcessExecutionEvent)
            if (exec_payload_seen || connect_payload_seen || file_payload_seen || lifecycle_payload_seen || mmap_payload_seen) return false;
            exec_payload_seen = true;
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_exec_event(s_ptr, s_len, exec_parsed)) return false;
        } else if (tag == 6 && wire == 2) { // connect (SocketConnectEvent)
            if (exec_payload_seen || connect_payload_seen || file_payload_seen || lifecycle_payload_seen || mmap_payload_seen) return false;
            connect_payload_seen = true;
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_connect_event(s_ptr, s_len, connect_parsed)) return false;
        } else if (tag == 7 && wire == 2) { // file (FileOpenEvent)
            if (exec_payload_seen || connect_payload_seen || file_payload_seen || lifecycle_payload_seen || mmap_payload_seen) return false;
            file_payload_seen = true;
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_file_event(s_ptr, s_len, file_parsed)) return false;
        } else if (tag == 8 && wire == 2) { // lifecycle (ProcessLifecycleEvent)
            if (exec_payload_seen || connect_payload_seen || file_payload_seen || lifecycle_payload_seen || mmap_payload_seen) return false;
            lifecycle_payload_seen = true;
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_lifecycle_event(s_ptr, s_len, lifecycle_parsed)) return false;
        } else if (tag == 9 && wire == 2) { // mmap (MmapMemoryEvent)
            if (exec_payload_seen || connect_payload_seen || file_payload_seen || lifecycle_payload_seen || mmap_payload_seen) return false;
            mmap_payload_seen = true;
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return false;
            if (!parse_mmap_event(s_ptr, s_len, mmap_parsed)) return false;
        } else {
            if (!skip_field(wire, ptr, end)) return false;
        }
    }

    constexpr uint32_t required_headers = (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3);
    if ((seen & required_headers) != required_headers || event_id.empty() || temporal_ptr == nullptr || kernel_sequence == 0) {
        return false;
    }

    if (!exec_payload_seen && !connect_payload_seen && !file_payload_seen && !lifecycle_payload_seen && !mmap_payload_seen) {
        return false;
    }
    const int payload_count = (exec_payload_seen ? 1 : 0) + (connect_payload_seen ? 1 : 0) + (file_payload_seen ? 1 : 0) + (lifecycle_payload_seen ? 1 : 0) + (mmap_payload_seen ? 1 : 0);
    if (payload_count != 1) {
        return false;
    }
    const uint32_t payload_syscall = exec_payload_seen ? 1u : connect_payload_seen ? 2u :
        file_payload_seen ? 3u : lifecycle_payload_seen ? 4u : 5u;
    if (syscall_type != payload_syscall) return false;

    if (exec_payload_seen) {
        if (!parse_temporal(temporal_ptr, temporal_len, exec_parsed)) return false;
        exec_parsed.event_id = std::move(event_id);
        exec_parsed.syscall_type = syscall_type;
        exec_parsed.kernel_sequence = kernel_sequence;
        if (exec_parsed.comm.empty() && !exec_parsed.binary_path.empty()) {
            exec_parsed.comm = extract_comm_from_path(exec_parsed.binary_path);
        }
        out.exec_payload = std::move(exec_parsed);
        return true;
    }

    if (connect_payload_seen) {
        if (!parse_temporal(temporal_ptr, temporal_len, connect_parsed)) return false;
        connect_parsed.event_id = std::move(event_id);
        connect_parsed.syscall_type = syscall_type;
        connect_parsed.kernel_sequence = kernel_sequence;
        out.connect_payload = std::move(connect_parsed);
        return true;
    }

    if (file_payload_seen) {
        if (!parse_temporal(temporal_ptr, temporal_len, file_parsed)) return false;
        file_parsed.event_id = std::move(event_id);
        file_parsed.syscall_type = syscall_type;
        file_parsed.kernel_sequence = kernel_sequence;
        out.file_payload = std::move(file_parsed);
        return true;
    }

    if (lifecycle_payload_seen) {
        if (!parse_temporal(temporal_ptr, temporal_len, lifecycle_parsed)) return false;
        lifecycle_parsed.event_id = std::move(event_id);
        lifecycle_parsed.syscall_type = syscall_type;
        lifecycle_parsed.kernel_sequence = kernel_sequence;
        out.lifecycle_payload = std::move(lifecycle_parsed);
        return true;
    }

    if (mmap_payload_seen) {
        if (!parse_temporal(temporal_ptr, temporal_len, mmap_parsed)) return false;
        mmap_parsed.event_id = std::move(event_id);
        mmap_parsed.syscall_type = syscall_type;
        mmap_parsed.kernel_sequence = kernel_sequence;
        out.mmap_payload = std::move(mmap_parsed);
        return true;
    }

    return false;
}

std::optional<ParsedEvidence> ProtoDecoder::parse_envelope(const uint8_t* data, size_t len,bool remote_ids) {
    if (data == nullptr || len == 0 || len > MAX_FRAME_SIZE) {
        return std::nullopt;
    }

    const uint8_t* ptr = data;
    const uint8_t* end = data + len;

    ParsedEvidence evidence;
    bool payload_type_seen = false;
    bool payload_seen = false;

    while (ptr < end) {
        uint32_t tag = 0, wire = 0;
        if (!read_tag(ptr, end, tag, wire)) return std::nullopt;

        if (tag == 1 && wire == 2) { // payload_type
            if (payload_type_seen || !read_utf8_string(ptr, end, evidence.payload_type, 128)) return std::nullopt;
            payload_type_seen = true;
        } else if (tag == 2 && wire == 2) { // payload
            if (payload_seen || !read_bounded_bytes(ptr, end, evidence.raw_payload, MAX_FRAME_SIZE)) return std::nullopt;
            payload_seen = true;
        } else if (tag == 3 && wire == 2) { // signatures (repeated SignatureEntry)
            if (evidence.signatures.size() >= 8) return std::nullopt;
            const uint8_t* s_ptr = nullptr;
            size_t s_len = 0;
            if (!read_length_delimited(ptr, end, s_ptr, s_len)) return std::nullopt;

            ParsedSignature sig_entry;
            bool key_id_seen = false;
            bool signature_seen = false;
            const uint8_t* sub_ptr = s_ptr;
            const uint8_t* sub_end = s_ptr + s_len;
            while (sub_ptr < sub_end) {
                uint32_t sub_tag = 0, sub_wire = 0;
                if (!read_tag(sub_ptr, sub_end, sub_tag, sub_wire)) return std::nullopt;

                if (sub_tag == 1 && sub_wire == 2) {
                    if (key_id_seen || !read_utf8_string(sub_ptr, sub_end, sig_entry.key_id, remote_ids?512:32)) return std::nullopt;
                    key_id_seen = true;
                } else if (sub_tag == 2 && sub_wire == 2) {
                    if (signature_seen || !read_bounded_bytes(sub_ptr, sub_end, sig_entry.sig, 64)) return std::nullopt;
                    signature_seen = true;
                } else {
                    if (!skip_field(sub_wire, sub_ptr, sub_end)) return std::nullopt;
                }
            }
            const bool remote_id=remote_ids&&sig_entry.key_id.starts_with("spiffe://")&&sig_entry.key_id.size()>9&&
                std::all_of(sig_entry.key_id.begin(),sig_entry.key_id.end(),[](unsigned char b){return b>0x20&&b<0x7f;});
            if (!key_id_seen || !signature_seen || (!is_lower_hex_key_id(sig_entry.key_id)&&!remote_id) || sig_entry.sig.size() != 64) {
                return std::nullopt;
            }
            if (std::any_of(evidence.signatures.begin(), evidence.signatures.end(), [&](const ParsedSignature& prior) {
                    return prior.key_id == sig_entry.key_id;
                })) return std::nullopt;
            evidence.signatures.push_back(std::move(sig_entry));
        } else {
            if (!skip_field(wire, ptr, end)) return std::nullopt;
        }
    }

    if (!payload_type_seen || !payload_seen || evidence.raw_payload.empty() || evidence.signatures.empty() ||
        !supported_payload_type(evidence.payload_type)) {
        return std::nullopt;
    }

    return evidence;
}

bool ProtoDecoder::verify_dsse(ParsedEvidence& evidence, const TrustedEvidenceKeys& trusted_keys,
    const RemoteEvidenceEnrollment* remote,std::string_view observer) {
    if (!supported_payload_type(evidence.payload_type) ||
        evidence.raw_payload.empty() || evidence.raw_payload.size() > MAX_FRAME_SIZE ||
        evidence.signatures.empty() || evidence.signatures.size() > 8 || trusted_keys.empty()) {
        return false;
    }

    // Build DSSE PAE prefix into a stack buffer without allocating on the heap:
    // Format: "DSSEv1 <len(type)> <type> <len(payload)> "
    char pae_prefix[128];
    size_t pae_len = 0;
    std::memcpy(pae_prefix + pae_len, "DSSEv1 ", 7);
    pae_len += 7;

    const auto res1 = std::to_chars(pae_prefix + pae_len, pae_prefix + sizeof(pae_prefix), evidence.payload_type.size());
    if (res1.ec != std::errc()) return false;
    pae_len = static_cast<size_t>(res1.ptr - pae_prefix);
    pae_prefix[pae_len++] = ' ';

    if (pae_len + evidence.payload_type.size() + 1 >= sizeof(pae_prefix)) return false;
    std::memcpy(pae_prefix + pae_len, evidence.payload_type.data(), evidence.payload_type.size());
    pae_len += evidence.payload_type.size();
    pae_prefix[pae_len++] = ' ';

    const auto res2 = std::to_chars(pae_prefix + pae_len, pae_prefix + sizeof(pae_prefix), evidence.raw_payload.size());
    if (res2.ec != std::errc()) return false;
    pae_len = static_cast<size_t>(res2.ptr - pae_prefix);
    pae_prefix[pae_len++] = ' ';

    for (const auto& signature : evidence.signatures) {
        if(remote) {
            const auto source=remote->sources.find(signature.key_id);
            if(source==remote->sources.end()||source->second!=observer) continue;
        }
        const auto key_it = trusted_keys.find(signature.key_id);
        if (key_it == trusted_keys.end()) continue;
        if (signature.sig.size() != 64) return false;
        if (key_it->second.size() != 32) return false;

        void* vk = kargus_verifying_key_create(key_it->second.data());
        if (!vk) return false;

        const int32_t rc = kargus_verify_dsse_chunked(
            vk,
            signature.sig.data(),
            reinterpret_cast<const uint8_t*>(pae_prefix),
            pae_len,
            evidence.raw_payload.data(),
            evidence.raw_payload.size()
        );
        kargus_verifying_key_destroy(vk);

        if (rc == KARGUS_VERIFY_OK) {
            evidence.verified_signer_key_id = signature.key_id;
            return true;
        }
    }
    return false;
}

bool ProtoDecoder::is_complete_process_identity(const std::string& boot, const std::string& group,
    uint64_t birth, uint32_t pid, uint64_t mount) {
    if (!is_canonical_nonzero_uuid(boot) || group.empty() || group.front() == '0' ||
        birth == 0 || birth >= kMaxSaneMonotonicTimestampNs || pid == 0 || mount == 0)
        return false;
    uint64_t group_id = 0;
    const auto parsed = std::from_chars(group.data(), group.data() + group.size(), group_id, 10);
    return parsed.ec == std::errc{} && parsed.ptr == group.data() + group.size() && group_id != 0;
}

std::optional<VerifiedEvidence> ProtoDecoder::parse_and_verify_evidence_object(
    const uint8_t* data, size_t len, const TrustedEvidenceKeys& trusted_keys) {
    EvidenceVerificationFailure failure;
    return parse_and_verify_evidence_object(data, len, trusted_keys, failure);
}

std::optional<VerifiedEvidence> ProtoDecoder::parse_and_verify_evidence_object(
    const uint8_t* data, size_t len, const TrustedEvidenceKeys& trusted_keys,
    EvidenceVerificationFailure& failure) {
    return parse_and_verify_evidence_impl(data,len,trusted_keys,failure);
}

std::optional<VerifiedEvidence> ProtoDecoder::parse_and_verify_evidence_impl(
    const uint8_t* data,size_t len,const TrustedEvidenceKeys& trusted_keys,EvidenceVerificationFailure& failure,
    const RemoteEvidenceEnrollment* remote,std::string_view observer) {
    failure = EvidenceVerificationFailure::Invalid;
    auto envelope = parse_envelope(data, len,remote!=nullptr);
    if (!envelope.has_value()) return std::nullopt;
    if (!verify_dsse(envelope.value(), trusted_keys,remote,observer)) {
        failure = EvidenceVerificationFailure::Unauthenticated;
        return std::nullopt;
    }

    auto& verified_envelope = envelope.value();
    const uint8_t* observation=verified_envelope.raw_payload.data();
    size_t observation_len=verified_envelope.raw_payload.size();
    const bool direct_local_v2=verified_envelope.payload_type==v2_payload_type;
    const bool origin_wrapper=verified_envelope.payload_type==origin_v2_payload_type;
    if(origin_wrapper) {
        ParsedObservationEnvelopeV2 parsed_wrapper;
        if(!parse_observation_envelope_v2(observation,observation_len,parsed_wrapper))return std::nullopt;
        verified_envelope.observation_envelope_v2=parsed_wrapper;
        observation=verified_envelope.raw_payload.data()+parsed_wrapper.observation_offset;
        observation_len=parsed_wrapper.observation_length;
    }
    const bool local_v2_context=direct_local_v2||
        (origin_wrapper&&verified_envelope.observation_envelope_v2->observation_encoding==3);
    if(local_v2_context) {
        const uint8_t* ptr=observation;
        const uint8_t* end=ptr+observation_len;
        uint8_t seen=0;
        observation=nullptr;
        observation_len=0;
        while(ptr<end) {
            uint32_t tag=0,wire=0;
            if(!read_tag(ptr,end,tag,wire)) return std::nullopt;
            if(tag>=1&&tag<=5) {
                const auto bit=static_cast<uint8_t>(1u<<(tag-1));
                if(seen&bit) return std::nullopt;
                seen|=bit;
                if(tag==1) {
                    if(wire!=2||!read_length_delimited(ptr,end,observation,observation_len)||!observation_len) return std::nullopt;
                } else {
                    uint64_t value=0;
                    if(wire!=0||!read_varint(ptr,end,value)) return std::nullopt;
                    if(tag==2) verified_envelope.producer_epoch=value;
                    else if(tag==3) verified_envelope.producer_sequence=value;
                    else if(tag==4) {
                        if(value!=1) return std::nullopt;
                        verified_envelope.clock_domain=1;
                    } else {
                        if(value!=1&&value!=2) return std::nullopt;
                        verified_envelope.entry_kind=static_cast<uint32_t>(value);
                    }
                }
            } else if(!skip_field(wire,ptr,end)) return std::nullopt;
        }
        if(seen!=31||!verified_envelope.producer_epoch||!verified_envelope.producer_sequence) return std::nullopt;
    }
    if(!parse_observation_event(observation,observation_len,verified_envelope)) return std::nullopt;
    if(local_v2_context) {
        const uint64_t sequence=verified_envelope.exec_payload ? verified_envelope.exec_payload->kernel_sequence :
            verified_envelope.file_payload ? verified_envelope.file_payload->kernel_sequence :
            verified_envelope.connect_payload ? verified_envelope.connect_payload->kernel_sequence :
            verified_envelope.mmap_payload ? verified_envelope.mmap_payload->kernel_sequence :
            verified_envelope.lifecycle_payload ? verified_envelope.lifecycle_payload->kernel_sequence : 0;
        if(sequence!=verified_envelope.producer_sequence||verified_envelope.entry_kind!=(verified_envelope.lifecycle_payload ? 2u:1u)) return std::nullopt;
        // V2 uses these identities across numeric compact storage and textual
        // graph keys. Require one representation in this version, while keeping
        // the explicitly negotiated legacy parser's behavior unchanged.
        const auto valid_target = [&](const auto& event, uint32_t syscall) {
            return event.syscall_type == syscall && is_complete_process_identity(event.host_boot_uuid,
                event.cgroup_uuid, event.birth_time_ns, event.host_pid, event.mnt_ns_id);
        };
        if (verified_envelope.exec_payload) {
            auto& event = *verified_envelope.exec_payload;
            if (!valid_target(event, 1)) return std::nullopt;
        } else if (verified_envelope.connect_payload) {
            if (!valid_target(*verified_envelope.connect_payload, 2)) return std::nullopt;
        } else if (verified_envelope.file_payload) {
            if (!valid_target(*verified_envelope.file_payload, 3)) return std::nullopt;
        } else if (verified_envelope.lifecycle_payload) {
            const auto& event = *verified_envelope.lifecycle_payload;
            if (!valid_target(event, 4) || (!event.is_fork() && !event.is_exit() && !event.is_cred()) ||
                (event.is_fork() && !event.has_child_anchor)) return std::nullopt;
            if (event.has_child_anchor &&
                (!event.is_fork() || !is_complete_process_identity(event.child_host_boot_uuid, event.child_cgroup_uuid,
                    event.child_birth_time_ns, event.child_host_pid, event.child_mnt_ns_id) ||
                 event.child_host_boot_uuid != event.host_boot_uuid ||
                 event.child_host_pid != event.child_pid)) return std::nullopt;
        } else if (verified_envelope.mmap_payload) {
            if (!valid_target(*verified_envelope.mmap_payload, 5)) return std::nullopt;
        } else {
            return std::nullopt;
        }
    }
    if(origin_wrapper&&!observation_matches_signed_timing(verified_envelope))return std::nullopt;
    if (verified_envelope.exec_payload) {
        auto& event = *verified_envelope.exec_payload;
        if (event.has_parent_anchor) {
            const bool complete = is_complete_process_identity(event.parent_host_boot_uuid, event.parent_cgroup_uuid,
                event.parent_birth_time_ns, event.parent_host_pid, event.parent_mnt_ns_id);
            // The deployed producer can report PID/birth without the
            // parent's cgroup/namespace. Preserve those signed hints while
            // refusing to treat them as the complete ADR-0017 identity.
            const bool incomplete_hint = event.parent_cgroup_uuid.empty() &&
                event.parent_mnt_ns_id == 0 && event.parent_host_pid != 0 &&
                event.parent_birth_time_ns <= event.birth_time_ns;
            if ((!complete && !incomplete_hint) ||
                event.parent_host_boot_uuid != event.host_boot_uuid ||
                event.parent_host_pid != event.parent_pid) return std::nullopt;
            if (!complete) {
                event.has_parent_anchor = false;
                event.parent_identity_incomplete = true;
                event.traversal_uncertainty = true;
            }
        }
    }
    failure = EvidenceVerificationFailure::None;
    return VerifiedEvidence(std::move(verified_envelope));
}

DagNode ProtoDecoder::to_dag_node(const ParsedSocketConnect& conn) {
    DagNode node;
    node.id = "proc:v1:" + conn.host_boot_uuid + ":" + conn.cgroup_uuid + ":";
    append_decimal(node.id, conn.birth_time_ns);
    node.id.push_back(':');
    append_decimal(node.id, conn.host_pid);
    node.id.push_back(':');
    append_decimal(node.id, conn.mnt_ns_id);

    if (!conn.unix_path.empty()) {
        node.label = "connect:unix:" + conn.unix_path;
    } else if (!conn.remote_ip.empty()) {
        node.label = "connect:" + conn.remote_ip + ":" + std::to_string(conn.remote_port);
    } else {
        node.label = "connect:family_" + std::to_string(conn.family);
    }

    node.risk_state = StateRisk::Unassessed;
    node.birth_boottime_ns = conn.birth_time_ns;
    node.host_pid = conn.host_pid;
    node.uid = conn.uid;
    node.binary_path = "";
    node.is_critical_service = false;
    node.traversal_uncertainty = false;
    node.parent_pid = 0;
    node.host_boot_uuid = conn.host_boot_uuid;
    node.cgroup_uuid = conn.cgroup_uuid;
    node.mnt_ns_id = conn.mnt_ns_id;
    return node;
}

std::optional<VerifiedMeshEvidence> ProtoDecoder::parse_and_verify_mesh_ingress(
    std::span<const uint8_t> body,const RemoteEvidenceEnrollment& enrollment,
    EvidenceVerificationFailure& failure) {
    failure=EvidenceVerificationFailure::Invalid;
    const auto context=MeshIngressView::decode(body);
    if(!context) return std::nullopt;
    const auto frame=context->original_mesh_frame;
    const uint8_t *ptr=frame.data(),*end=ptr+frame.size(),*header=nullptr,*envelope=nullptr,*digest=nullptr;
    size_t header_len=0,envelope_len=0,digest_len=0;uint32_t seen=0;
    while(ptr<end) {
        uint32_t field=0,wire=0;if(!read_tag(ptr,end,field,wire)) return std::nullopt;
        if(field>=1&&field<=4) {
            const uint32_t bit=1u<<(field-1);
            if(wire!=2||(seen&bit)) return std::nullopt;
            seen|=bit;const uint8_t* value=nullptr;size_t length=0;
            if(!read_length_delimited(ptr,end,value,length)) return std::nullopt;
            if(field==1){header=value;header_len=length;}
            else if(field==2){envelope=value;envelope_len=length;}
            else if(field==3){digest=value;digest_len=length;}
            else if(length>256) return std::nullopt;
        } else if(!skip_field(wire,ptr,end)) return std::nullopt;
    }
    if((seen&7)!=7||!header_len||!envelope_len||digest_len!=32) return std::nullopt;
    ptr=header;end=ptr+header_len;seen=0;
    while(ptr<end) {
        uint32_t field=0,wire=0;if(!read_tag(ptr,end,field,wire)) return std::nullopt;
        if(field>=1&&field<=6) {
            const uint32_t bit=1u<<(field-1);
            if((seen&bit)||wire!=(field<=3?2u:0u)) return std::nullopt;
            seen|=bit;
            if(field<=3) {
                std::string value;
                if(!read_utf8_string(ptr,end,value,field==1?64:512)||value.empty()) return std::nullopt;
                if(field==2&&value!=context->transport_sender_spiffe_id) return std::nullopt;
            } else {
                uint64_t value=0;
                if(!read_varint(ptr,end,value)||!value||(field==6&&value>=kMaxSaneMonotonicTimestampNs)) return std::nullopt;
            }
        } else if(!skip_field(wire,ptr,end)) return std::nullopt;
    }
    if(seen!=63) return std::nullopt;
    // Match the gateway journal's exact peer-scoped work identity. No DSSE or
    // mesh frame is reserialized, so unknown retained fields remain immutable.
    constexpr char domain[]="mesh inbound work exact frame v1\0";
    blake3_hasher hash;blake3_hasher_init(&hash);blake3_hasher_update(&hash,domain,sizeof(domain)-1);
    std::array<uint8_t,8> peer_size{};const uint64_t length=context->transport_sender_spiffe_id.size();
    for(size_t i=0;i<8;++i) peer_size[i]=static_cast<uint8_t>(length>>(8*i));
    blake3_hasher_update(&hash,peer_size.data(),peer_size.size());
    blake3_hasher_update(&hash,context->transport_sender_spiffe_id.data(),context->transport_sender_spiffe_id.size());
    blake3_hasher_update(&hash,frame.data(),frame.size());
    std::array<uint8_t,32> identity{};blake3_hasher_finalize(&hash,identity.data(),identity.size());
    if(identity!=context->work_identity) return std::nullopt;
    auto verified=parse_and_verify_evidence_impl(envelope,envelope_len,enrollment.keys,failure,
        &enrollment,context->original_observer_id);
    if(!verified) return std::nullopt;
    const auto& payload=verified->get().raw_payload;
    blake3_hasher_init(&hash);blake3_hasher_update(&hash,payload.data(),payload.size());
    blake3_hasher_finalize(&hash,identity.data(),identity.size());
    if(!std::equal(identity.begin(),identity.end(),digest)) {
        failure=EvidenceVerificationFailure::Invalid;return std::nullopt;
    }
    failure=EvidenceVerificationFailure::None;
    return VerifiedMeshEvidence(body,*context,std::move(*verified));
}

DagNode ProtoDecoder::to_dag_node(const ParsedProcessExec& exec) {
    DagNode node;
    node.id = "proc:v1:" + exec.host_boot_uuid + ":" + exec.cgroup_uuid + ":";
    append_decimal(node.id, exec.birth_time_ns);
    node.id.push_back(':');
    append_decimal(node.id, exec.host_pid);
    node.id.push_back(':');
    append_decimal(node.id, exec.mnt_ns_id);

    if (!exec.comm.empty()) {
        node.label = exec.comm;
    } else if (!exec.binary_path.empty()) {
        node.label = extract_comm_from_path(exec.binary_path);
    } else {
        node.label = "pid-" + std::to_string(exec.host_pid);
    }

    node.risk_state = StateRisk::Unassessed;
    node.birth_boottime_ns = exec.birth_time_ns;
    node.host_pid = exec.host_pid;
    node.uid = exec.uid;
    node.binary_path = exec.binary_path;

    // Critical service detection (INV-ACT-10)
    node.is_critical_service = (exec.host_pid <= 1 ||
                                exec.binary_path == "/sbin/init" ||
                                exec.binary_path == "/usr/lib/systemd/systemd" ||
                                exec.binary_path == "/usr/bin/kubelet" ||
                                exec.binary_path == "/usr/sbin/sshd");
    node.traversal_uncertainty = exec.traversal_uncertainty;
    node.parent_pid = exec.parent_pid > 0 ? exec.parent_pid : exec.parent_host_pid;
    node.host_boot_uuid = exec.host_boot_uuid;
    node.cgroup_uuid = exec.cgroup_uuid;
    node.mnt_ns_id = exec.mnt_ns_id;
    return node;
}

DagNode ProtoDecoder::to_dag_node(const ParsedFileOpen& file) {
    DagNode node;
    node.id = "proc:v1:" + file.host_boot_uuid + ":" + file.cgroup_uuid + ":";
    append_decimal(node.id, file.birth_time_ns);
    node.id.push_back(':');
    append_decimal(node.id, file.host_pid);
    node.id.push_back(':');
    append_decimal(node.id, file.mnt_ns_id);

    if (!file.file_path.empty()) {
        node.label = "file:" + file.file_path;
    } else if (file.inode != 0) {
        node.label = "file:inode_" + std::to_string(file.inode);
    } else {
        node.label = "file:dev_" + std::to_string(file.device_id);
    }

    node.risk_state = StateRisk::Unassessed;
    node.birth_boottime_ns = file.birth_time_ns;
    node.host_pid = file.host_pid;
    node.uid = file.uid;
    node.binary_path = "";
    node.is_critical_service = false;
    node.traversal_uncertainty = false;
    node.parent_pid = 0;
    node.host_boot_uuid = file.host_boot_uuid;
    node.cgroup_uuid = file.cgroup_uuid;
    node.mnt_ns_id = file.mnt_ns_id;
    return node;
}

DagNode ProtoDecoder::to_dag_node(const ParsedLifecycle& lifecycle) {
    DagNode node;
    node.id = "proc:v1:" + lifecycle.host_boot_uuid + ":" + lifecycle.cgroup_uuid + ":";
    append_decimal(node.id, lifecycle.birth_time_ns);
    node.id.push_back(':');
    append_decimal(node.id, lifecycle.host_pid);
    node.id.push_back(':');
    append_decimal(node.id, lifecycle.mnt_ns_id);

    node.label = lifecycle.comm.empty() ? ("pid-" + std::to_string(lifecycle.host_pid)) : lifecycle.comm;
    node.risk_state = StateRisk::Unassessed;
    node.birth_boottime_ns = lifecycle.birth_time_ns;
    node.host_pid = lifecycle.host_pid;
    node.uid = lifecycle.uid;
    node.binary_path = "";
    node.is_critical_service = (lifecycle.host_pid <= 1);
    node.traversal_uncertainty = false;
    node.parent_pid = 0;
    node.host_boot_uuid = lifecycle.host_boot_uuid;
    node.cgroup_uuid = lifecycle.cgroup_uuid;
    node.mnt_ns_id = lifecycle.mnt_ns_id;
    return node;
}

DagNode ProtoDecoder::to_dag_node(const ParsedMmap& mmap) {
    DagNode node;
    node.id = "proc:v1:" + mmap.host_boot_uuid + ":" + mmap.cgroup_uuid + ":";
    append_decimal(node.id, mmap.birth_time_ns);
    node.id.push_back(':');
    append_decimal(node.id, mmap.host_pid);
    node.id.push_back(':');
    append_decimal(node.id, mmap.mnt_ns_id);

    if (!mmap.backing_path.empty()) {
        node.label = "mmap:" + mmap.backing_path;
    } else {
        node.label = "mmap:anon";
    }

    node.risk_state = StateRisk::Unassessed;
    node.birth_boottime_ns = mmap.birth_time_ns;
    node.host_pid = mmap.host_pid;
    node.uid = mmap.uid;
    node.binary_path = "";
    node.is_critical_service = false;
    node.traversal_uncertainty = false;
    node.parent_pid = 0;
    node.host_boot_uuid = mmap.host_boot_uuid;
    node.cgroup_uuid = mmap.cgroup_uuid;
    node.mnt_ns_id = mmap.mnt_ns_id;
    return node;
}

} // namespace kargus::assess
