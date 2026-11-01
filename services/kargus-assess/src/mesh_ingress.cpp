// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#include "kargus/assess/mesh_ingress.hpp"
#include <algorithm>

namespace kargus::assess {
namespace {
template<size_t N> bool nonzero(const std::array<uint8_t,N>& value) {
    return std::any_of(value.begin(),value.end(),[](uint8_t b){return b!=0;});
}
bool valid_id(std::string_view value) {
    return value.size()>9 && value.size()<=512 && value.starts_with("spiffe://") &&
        std::all_of(value.begin(),value.end(),[](unsigned char b){return b>0x20&&b<0x7f;});
}
struct Cursor {
    std::span<const uint8_t> remaining;
    bool integer(uint64_t& value) {
        value=0;
        for(size_t i=0;i<10;++i) {
            if(remaining.empty()) return false;
            const auto b=remaining.front();remaining=remaining.subspan(1);
            if(i==9 && b>1) return false;
            value|=uint64_t(b&127)<<(7*i);
            if((b&128)==0) return i==0||b!=0;
        }
        return false;
    }
    bool tag(uint64_t expected) {uint64_t key{};return integer(key)&&key==expected;}
    bool scalar(uint64_t expected) {uint64_t n{};return integer(n)&&n==expected;}
    bool bytes(std::span<const uint8_t>& value) {
        uint64_t length{};
        if(!integer(length)||length>mesh_ingress_frame_bytes||length>remaining.size()) return false;
        value=remaining.first(static_cast<size_t>(length));remaining=remaining.subspan(static_cast<size_t>(length));return true;
    }
};
size_t integer_len(uint64_t n) {size_t length=1;while(n>127){n>>=7;++length;}return length;}
size_t blob_len(size_t n) {return 1+integer_len(n)+n;}
void integer(uint64_t n,std::span<uint8_t> out,size_t& offset) {
    while(n>127){out[offset++]=static_cast<uint8_t>((n&127)|128);n>>=7;}out[offset++]=static_cast<uint8_t>(n);
}
void blob(uint8_t key,std::span<const uint8_t> bytes,std::span<uint8_t> out,size_t& offset) {
    out[offset++]=key;integer(bytes.size(),out,offset);
    std::copy(bytes.begin(),bytes.end(),out.begin()+offset);offset+=bytes.size();
}
bool valid_result(MeshReceiptOutcome outcome,MeshReceiptReason reason) {
    switch(outcome) {
        case MeshReceiptOutcome::Retained:case MeshReceiptOutcome::AlreadyRetained:return reason==MeshReceiptReason::None;
        case MeshReceiptOutcome::Rejected:return reason!=MeshReceiptReason::None;
        case MeshReceiptOutcome::Unknown:return reason==MeshReceiptReason::Unavailable;
    }
    return false;
}
} // namespace

std::optional<MeshIngressView> MeshIngressView::decode(std::span<const uint8_t> body) {
    if(body.empty()||body.size()>mesh_ingress_frame_bytes) return std::nullopt;
    Cursor cursor{body};MeshIngressView value;std::span<const uint8_t> bytes;
    if(!cursor.tag(8)||!cursor.scalar(2)||!cursor.tag(18)||!cursor.bytes(bytes)||bytes.size()!=32) return std::nullopt;
    std::copy(bytes.begin(),bytes.end(),value.work_identity.begin());
    if(!cursor.tag(26)||!cursor.bytes(bytes)||bytes.size()!=16) return std::nullopt;
    std::copy(bytes.begin(),bytes.end(),value.receiver_boot_id.begin());
    if(!cursor.tag(32)||!cursor.integer(value.receiver_arrival_monotonic_ns)||!cursor.tag(42)||!cursor.bytes(bytes)) return std::nullopt;
    value.transport_sender_spiffe_id={reinterpret_cast<const char*>(bytes.data()),bytes.size()};
    if(!cursor.tag(50)||!cursor.bytes(bytes)) return std::nullopt;
    value.original_observer_id={reinterpret_cast<const char*>(bytes.data()),bytes.size()};
    if(!cursor.tag(58)||!cursor.bytes(value.original_mesh_frame)||!cursor.tag(64)||!cursor.scalar(1)||
        !cursor.tag(72)||!cursor.scalar(0)||!cursor.remaining.empty()||!value.encoded_size()) return std::nullopt;
    return value;
}

std::optional<size_t> MeshIngressView::encoded_size() const {
    if(!nonzero(work_identity)||!nonzero(receiver_boot_id)||!receiver_arrival_monotonic_ns||
        receiver_arrival_monotonic_ns>=10'000'000'000'000'000'000ULL||
        !valid_id(transport_sender_spiffe_id)||!valid_id(original_observer_id)||
        original_mesh_frame.empty()||original_mesh_frame.size()>mesh_ingress_frame_bytes) return std::nullopt;
    const auto size=2+34+18+1+integer_len(receiver_arrival_monotonic_ns)+4+
        blob_len(transport_sender_spiffe_id.size())+blob_len(original_observer_id.size())+blob_len(original_mesh_frame.size());
    if(size>mesh_ingress_frame_bytes) return std::nullopt;
    return size;
}

bool MeshIngressView::encode(std::span<uint8_t> output,size_t& written) const {
    written=0;const auto size=encoded_size();if(!size||output.size()<*size) return false;
    output[written++]=8;output[written++]=2;
    blob(18,work_identity,output,written);blob(26,receiver_boot_id,output,written);
    output[written++]=32;integer(receiver_arrival_monotonic_ns,output,written);
    blob(42,{reinterpret_cast<const uint8_t*>(transport_sender_spiffe_id.data()),transport_sender_spiffe_id.size()},output,written);
    blob(50,{reinterpret_cast<const uint8_t*>(original_observer_id.data()),original_observer_id.size()},output,written);
    blob(58,original_mesh_frame,output,written);
    output[written++]=64;output[written++]=1;output[written++]=72;output[written++]=0;return true;
}

std::array<uint8_t,mesh_receipt_bytes> MeshReceipt::encode() const {
    std::array<uint8_t,mesh_receipt_bytes> out{};
    out[0]='K';out[1]='M';out[2]='R';out[3]='2';out[4]=static_cast<uint8_t>(outcome);out[5]=static_cast<uint8_t>(reason);
    std::copy(receiver_boot_id.begin(),receiver_boot_id.end(),out.begin()+8);
    std::copy(work_identity.begin(),work_identity.end(),out.begin()+24);
    std::copy(request_digest.begin(),request_digest.end(),out.begin()+56);return out;
}
std::optional<MeshReceipt> MeshReceipt::decode(std::span<const uint8_t> raw) {
    if(raw.size()!=mesh_receipt_bytes||raw[0]!='K'||raw[1]!='M'||raw[2]!='R'||raw[3]!='2'||
        raw[4]<1||raw[4]>4||raw[5]>4||raw[6]||raw[7]) return std::nullopt;
    MeshReceipt result;result.outcome=static_cast<MeshReceiptOutcome>(raw[4]);result.reason=static_cast<MeshReceiptReason>(raw[5]);
    if(!valid_result(result.outcome,result.reason)) return std::nullopt;
    std::copy_n(raw.begin()+8,16,result.receiver_boot_id.begin());std::copy_n(raw.begin()+24,32,result.work_identity.begin());
    std::copy_n(raw.begin()+56,32,result.request_digest.begin());
    if(!nonzero(result.receiver_boot_id)||!nonzero(result.work_identity)||!nonzero(result.request_digest)) return std::nullopt;
    return result;
}
bool MeshReceipt::confirms_custody(const MeshIngressView& request,const std::array<uint8_t,32>& digest) const {
    return request.encoded_size().has_value() && reason==MeshReceiptReason::None &&
        (outcome==MeshReceiptOutcome::Retained||outcome==MeshReceiptOutcome::AlreadyRetained) &&
        receiver_boot_id==request.receiver_boot_id&&work_identity==request.work_identity&&request_digest==digest&&nonzero(digest);
}
} // namespace kargus::assess
