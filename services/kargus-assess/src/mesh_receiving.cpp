// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#include "kargus/assess/mesh_receiving.hpp"
#include "blake3.h"
#include "kargus/assess/observation_clock.hpp"
#include <algorithm>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>

namespace kargus::assess {
std::optional<MeshReceivingStore::Config> MeshReceivingStore::directory_config(
    const std::string& directory,const std::array<uint8_t,16>& boot) {
    struct stat metadata{};
    if(directory.empty()||directory.front()!='/'||boot==std::array<uint8_t,16>{}||
        ::lstat(directory.c_str(),&metadata)!=0||!S_ISDIR(metadata.st_mode)||
        metadata.st_uid!=::geteuid()||(metadata.st_mode&077)!=0) return std::nullopt;
    constexpr char hex[]="0123456789abcdef";std::string name="mesh-";
    for(const auto b:boot){name.push_back(hex[b>>4]);name.push_back(hex[b&15]);}name+=".archive";
    constexpr uint64_t budget=16ULL*1024*1024;uint64_t historical=0;size_t files=0;
    std::error_code error;std::filesystem::directory_iterator entries(directory,error);
    if(error) return std::nullopt;
    for(const auto& entry:entries) {
        if(++files>10000) return std::nullopt;
        const auto leaf=entry.path().filename().string();
        if(leaf.size()!=45||!leaf.starts_with("mesh-")||!leaf.ends_with(".archive")||
            !std::all_of(leaf.begin()+5,leaf.begin()+37,[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');})||
            ::lstat(entry.path().c_str(),&metadata)!=0||!S_ISREG(metadata.st_mode)||metadata.st_uid!=::geteuid()||
            metadata.st_nlink!=1||(metadata.st_mode&077)!=0||metadata.st_size<0||static_cast<uint64_t>(metadata.st_size)>budget)
            return std::nullopt;
        if(leaf!=name) {historical+=static_cast<uint64_t>(metadata.st_size);if(historical>budget) return std::nullopt;}
    }
    const auto remaining=budget-historical;
    if(remaining<=mesh_ingress_frame_bytes+4096) return std::nullopt;
    return Config{{directory+"/"+name,remaining,10000,65536},boot};
}

std::optional<MeshReceiverTime> MeshReceiverTime::capture() {
    timespec time{};
    if(::clock_gettime(CLOCK_MONOTONIC,&time)!=0||time.tv_sec<0||time.tv_nsec<0||time.tv_nsec>=1000000000L) return std::nullopt;
    const auto seconds=static_cast<uint64_t>(time.tv_sec);
    constexpr uint64_t limit=10'000'000'000'000'000'000ULL;
    if(seconds>=limit/1000000000ULL) return std::nullopt;
    const auto boot=observation_boottime_ns();if(!boot) return std::nullopt;
    return MeshReceiverTime{seconds*1000000000ULL+static_cast<uint64_t>(time.tv_nsec),*boot};
}
MeshReceivingStore::MeshReceivingStore(const Config& config):archive_(config.archive),boot_(config.receiver_boot_id) {
    if(boot_==std::array<uint8_t,16>{}||!config.archive.record_capacity||config.archive.record_capacity>10000||
        !config.archive.scratch_capacity||config.archive.scratch_capacity>mesh_ingress_frame_bytes) {
        status_=Status::Invalid;return;
    }
    if(archive_.status()!=EvidenceArchive::Status::kOk||archive_.recovery_status()!=EvidenceArchive::Status::kOk) return;
    index_.resize(static_cast<size_t>(config.archive.record_capacity)*2+1);
    scratch_.resize(config.archive.scratch_capacity);
    status_=Status::Ready;
    const auto scan=archive_.visit_committed(&MeshReceivingStore::recover,this);
    if(scan!=EvidenceArchive::Status::kOk) {if(status_==Status::Ready) status_=Status::Unknown;return;}
    if(archive_.sync_committed()!=EvidenceArchive::Status::kOk) status_=Status::Unknown;
}

size_t MeshReceivingStore::find(const std::array<uint8_t,32>& work,bool& exists) const {
    exists=false;if(index_.empty()) return 0;
    uint64_t hash=0;for(size_t i=0;i<8;++i) hash|=uint64_t(work[i])<<(8*i);
    const auto start=static_cast<size_t>(hash%index_.size());
    for(size_t n=0;n<index_.size();++n) {
        const auto slot=(start+n)%index_.size();
        if(!index_[slot].occupied) return slot;
        if(index_[slot].work==work) {exists=true;return slot;}
    }
    return index_.size();
}

bool MeshReceivingStore::recover(void* context,const EvidenceArchive::RecordView& record) {
    auto& store=*static_cast<MeshReceivingStore*>(context);size_t written=0;
    if(store.archive_.read_into(record.reference,store.scratch_,written)!=EvidenceArchive::Status::kOk) return false;
    const auto request=MeshIngressView::decode(std::span(store.scratch_.data(),written));
    if(!request) return false;
    if(request->receiver_boot_id!=store.boot_) {store.status_=Status::WrongBoot;return false;}
    bool exists=false;const auto slot=store.find(request->work_identity,exists);
    if(exists||slot==store.index_.size()) return false;
    store.index_[slot]={true,request->work_identity,record.reference};++store.retained_count_;return true;
}

MeshReceipt MeshReceivingStore::receive(std::span<const uint8_t> body,const RemoteEvidenceEnrollment& enrollment,MeshReceiverTime now) {
    MeshReceipt receipt;const auto context=MeshIngressView::decode(body);
    if(!context) {receipt.outcome=MeshReceiptOutcome::Rejected;receipt.reason=MeshReceiptReason::Invalid;return receipt;}
    receipt.receiver_boot_id=context->receiver_boot_id;receipt.work_identity=context->work_identity;
    blake3_hasher hash;blake3_hasher_init(&hash);blake3_hasher_update(&hash,body.data(),body.size());
    blake3_hasher_finalize(&hash,receipt.request_digest.data(),receipt.request_digest.size());
    if(status_!=Status::Ready) return receipt;
    if(context->receiver_boot_id!=boot_) {receipt.outcome=MeshReceiptOutcome::Rejected;receipt.reason=MeshReceiptReason::Invalid;return receipt;}
    bool exists=false;const auto slot=find(context->work_identity,exists);
    if(exists) {
        // This is a historical ownership receipt, not renewed key authority or
        // live admission. Requiring today's enrollment would strand a lost ACK
        // after revocation despite these exact bytes already being retained.
        const auto& reference=index_[slot].reference;
        if(reference.digest!=receipt.request_digest||reference.length!=body.size()) {
            receipt.outcome=MeshReceiptOutcome::Rejected;receipt.reason=MeshReceiptReason::Invalid;return receipt;
        }
        size_t written=0;
        if(archive_.read_into(reference,scratch_,written)!=EvidenceArchive::Status::kOk||written!=body.size()||
            !std::equal(body.begin(),body.end(),scratch_.begin())) {status_=Status::Unknown;return receipt;}
        receipt.outcome=MeshReceiptOutcome::AlreadyRetained;receipt.reason=MeshReceiptReason::None;return receipt;
    }
    constexpr uint64_t limit=10'000'000'000'000'000'000ULL;
    if(!now.monotonic_ns||now.monotonic_ns>=limit||!now.boottime_ns||now.boottime_ns>=limit||
        context->receiver_arrival_monotonic_ns>now.monotonic_ns) return receipt;
    EvidenceVerificationFailure failure;
    const auto verified=ProtoDecoder::parse_and_verify_mesh_ingress(body,enrollment,failure);
    if(!verified) {
        receipt.outcome=MeshReceiptOutcome::Rejected;
        receipt.reason=failure==EvidenceVerificationFailure::Unauthenticated?MeshReceiptReason::Unauthenticated:MeshReceiptReason::Invalid;
        return receipt;
    }
    if(slot==index_.size()||body.size()>scratch_.size()) {
        receipt.outcome=MeshReceiptOutcome::Rejected;receipt.reason=MeshReceiptReason::ResourceLimit;return receipt;
    }
    EvidenceArchive::Reservation reservation;
    const auto prepared=archive_.prepare(body,now.boottime_ns,reservation);
    if(prepared==EvidenceArchive::Status::kResourceLimit) {
        receipt.outcome=MeshReceiptOutcome::Rejected;receipt.reason=MeshReceiptReason::ResourceLimit;return receipt;
    }
    if(prepared!=EvidenceArchive::Status::kOk) {status_=Status::Unknown;return receipt;}
    EvidenceArchive::ArchiveRef reference;
    if(archive_.commit(reservation,reference)!=EvidenceArchive::Status::kOk||
        archive_.sync_committed()!=EvidenceArchive::Status::kOk||reference.digest!=receipt.request_digest) {
        status_=Status::Unknown;return receipt;
    }
    index_[slot]={true,context->work_identity,reference};++retained_count_;
    receipt.outcome=MeshReceiptOutcome::Retained;receipt.reason=MeshReceiptReason::None;return receipt;
}

EvidenceArchive::Status MeshReceivingStore::read(const std::array<uint8_t,32>& work,std::span<uint8_t> output,size_t& written) {
    written=0;if(status_!=Status::Ready) return EvidenceArchive::Status::kUnknown;
    bool exists=false;const auto slot=find(work,exists);
    if(!exists) return EvidenceArchive::Status::kNotFound;
    return archive_.read_into(index_[slot].reference,output,written);
}
} // namespace kargus::assess
