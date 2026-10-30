#include "kargus/assess/durable_receiving.hpp"
#include "blake3.h"

#include <algorithm>
#include <limits>

namespace kargus::assess {
namespace {
using Digest=LocalV2Replay::Digest;
Digest hash(std::span<const uint8_t> bytes)noexcept {
    Digest out{};blake3_hasher h;blake3_hasher_init(&h);
    blake3_hasher_update(&h,bytes.data(),bytes.size());blake3_hasher_finalize(&h,out.data(),out.size());return out;
}
Digest hash(std::string_view bytes)noexcept {
    return hash(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(bytes.data()),bytes.size()));
}
bool nonzero(const Digest& value)noexcept {
    return std::any_of(value.begin(),value.end(),[](auto b){return b!=0;});
}
bool same_reference(const EvidenceArchive::ArchiveRef& a,const EvidenceArchive::ArchiveRef& b)noexcept {
    return a.absolute_offset==b.absolute_offset&&a.generation==b.generation&&a.length==b.length&&a.digest==b.digest;
}
} // namespace

ReceivingOwners::OwnerId DurableReceivingParticipant::assessment_id(const RecoveryContext& context,
    const RetainedState::SignerId& signer,uint64_t epoch,uint64_t sequence,const Digest& payload)noexcept {
    static constexpr char domain[]="kargus.local.assessment.v1";
    std::array<uint8_t,16> order{};
    for(size_t i=0;i<8;++i){order[i]=static_cast<uint8_t>(epoch>>(8*i));order[i+8]=static_cast<uint8_t>(sequence>>(8*i));}
    blake3_hasher h;blake3_hasher_init(&h);blake3_hasher_update(&h,domain,sizeof(domain)-1);
    blake3_hasher_update(&h,context.boot.data(),context.boot.size());blake3_hasher_update(&h,signer.data(),signer.size());
    blake3_hasher_update(&h,order.data(),order.size());blake3_hasher_update(&h,payload.data(),payload.size());
    blake3_hasher_update(&h,context.model.data(),context.model.size());Digest out{};
    blake3_hasher_finalize(&h,out.data(),out.size());return out;
}

DurableReceivingParticipant::DurableReceivingParticipant(const Config& config,RuntimeReceivingParticipant& runtime,
    ReceivingOwners& owners,HistoricalVerificationCatalog& historical,ReceivingJournal& journal,LocalV2Replay& replay,
    const ProtoDecoder::TrustedEvidenceKeys& keys,const std::optional<ReceiverCheckpoint::CommittedCut>& selected)
    :config_(config),runtime_(runtime),owners_(owners),historical_(historical),journal_(journal),replay_(replay),keys_(keys),selected_(selected) {
    // A tail must first be restored and checkpointed by the recovery coordinator.
    // A caller cannot establish READY merely by finding commit-looking log rows.
    failed_=!selected_matches()||!nonzero(config.admission_policy)||
        journal_.next_sequence()-journal_.checkpoint_cut()!=1;
}
DurableReceivingParticipant::~DurableReceivingParticipant(){if(pending_)cancel_exec(pending_->runtime);}
AdmissionParticipant::Status DurableReceivingParticipant::status()const noexcept{return failed_?Status::kUnknown:Status::kOk;}
bool DurableReceivingParticipant::selected_matches()const noexcept {
    return selected_&&selected_->binding().context==config_.context&&
        journal_.status()==ReceivingJournal::Status::kOk&&journal_.recovery_status()==ReceivingJournal::Status::kOk&&
        journal_.format()==ReceivingJournal::Format::kRecovery&&
        journal_.checkpoint_cut()==selected_->checkpoint().journal_cut&&journal_.checkpoint_digest()==selected_->checkpoint().digest;
}
void DurableReceivingParticipant::mark_unknown()noexcept{runtime_.mark_unknown();}
void DurableReceivingParticipant::fail()noexcept {
    failed_=true;replay_.mark_history_uncertain();runtime_.mark_unknown();
    if(!pending_)return;
    (void)runtime_.preserve_uncertain_ownership(pending_->runtime);
    runtime_.cancel_exec(pending_->runtime);
    if(!pending_->owner_committed)(void)owners_.cancel(pending_->owner);
    if(journal_.status()==ReceivingJournal::Status::kOk)(void)append(*pending_,ReceivingJournal::Kind::kAdmissionUnknown);
    (void)journal_.cancel(pending_->journal);
    pending_.reset();
}
bool DurableReceivingParticipant::append(Pending& pending,ReceivingJournal::Kind kind)noexcept {
    auto entry=pending.entry;entry.kind=kind;
    if(kind==ReceivingJournal::Kind::kOwnerAcquire){
        entry.owner=ReceivingJournal::Owner::kAssessmentWork;
        entry.owner_id=assessment_id(config_.context,entry.signer,entry.producer_epoch,entry.producer_sequence,entry.payload_digest);
    }
    uint64_t sequence{};return journal_.append(pending.journal,entry,sequence)==ReceivingJournal::Status::kOk;
}
bool DurableReceivingParticipant::replay_consumed(const Pending& pending)const noexcept {
    LocalV2Replay::Snapshot snapshot{};
    if(replay_.inspect(snapshot)!=LocalV2Replay::InspectionStatus::Ok)return true;
    for(const auto& w:snapshot.watermarks)if(w.used&&w.signer==pending.entry.signer)
        return w.epoch>pending.entry.producer_epoch||
            (w.epoch==pending.entry.producer_epoch&&w.sequence>=pending.entry.producer_sequence);
    return false;
}
AdmissionParticipant::Status DurableReceivingParticipant::prepare_observation(const VerifiedEvidence& verified,
    const RetainedState::EvidenceRef& reference,uint64_t now,Reservation& out) {
    out={};if(failed_||!selected_matches())return Status::kUnknown;
    if(pending_)return Status::kResourceLimit;
    const auto& evidence=verified.get();
    const auto found=keys_.find(evidence.verified_signer_key_id);
    if(found==keys_.end()||evidence.verified_signer_key_id.empty()||
        evidence.verified_signer_key_id.size()>ReceivingJournal::kMaxKeyIdBytes)return Status::kIncomplete;
    HistoricalVerificationCatalog::View old{};
    const bool known=historical_.find(evidence.verified_signer_key_id,old);
    if(known&&old.public_key!=found->second)return Status::kIncomplete;
    Pending p{};auto& e=p.entry;
    std::string_view boot;uint64_t observed{};
    const auto set_context=[&](const auto& event){boot=event.host_boot_uuid;observed=event.observed_time_ns;};
    if(evidence.exec_payload)set_context(*evidence.exec_payload);
    else if(evidence.connect_payload)set_context(*evidence.connect_payload);
    else if(evidence.file_payload)set_context(*evidence.file_payload);
    else if(evidence.lifecycle_payload)set_context(*evidence.lifecycle_payload);
    else return Status::kIncomplete;
    if(boot!=std::string_view(config_.context.boot.data(),config_.context.boot.size())||!observed||now<observed||
        reference.producer_epoch!=evidence.producer_epoch||reference.sequence!=evidence.producer_sequence)
        return Status::kInvalidCausality;
    e.transaction=journal_.next_sequence();e.evidence={reference.append_log_offset,reference.archive_generation,reference.length,reference.digest};
    e.signer=hash(evidence.verified_signer_key_id);e.payload_digest=hash(evidence.raw_payload);
    e.producer_epoch=evidence.producer_epoch;e.producer_sequence=evidence.producer_sequence;e.observed_boottime_ns=observed;
    e.facts.policy=config_.admission_policy;e.facts.configuration=config_.context.configuration;e.facts.model=config_.context.model;
    e.facts.public_key=found->second;e.facts.prepared_boottime_ns=now;e.facts.ingress_uid=config_.verified_ingress_uid;
    const auto chunks=known?0U:static_cast<uint32_t>((evidence.verified_signer_key_id.size()+ReceivingJournal::kKeyFragmentBytes-1)/ReceivingJournal::kKeyFragmentBytes);
    const auto reserved=journal_.reserve(chunks+4,p.journal);
    if(reserved!=ReceivingJournal::Status::kOk)return reserved==ReceivingJournal::Status::kResourceLimit?Status::kResourceLimit:Status::kUnknown;
    const auto release=[&](){if(p.runtime.token)runtime_.cancel_exec(p.runtime);if(p.owner.token)(void)owners_.cancel(p.owner);(void)journal_.cancel(p.journal);};
    ReceivingOwners::ClaimInput claim{};claim.archive=e.evidence;claim.signer_id=e.signer;
    claim.producer_epoch=e.producer_epoch;claim.producer_sequence=e.producer_sequence;claim.payload_digest=e.payload_digest;
    const auto owned=owners_.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
        assessment_id(config_.context,e.signer,e.producer_epoch,e.producer_sequence,e.payload_digest),claim,p.owner);
    if(owned!=ReceivingOwners::Status::kOk){release();return owned==ReceivingOwners::Status::kResourceLimit?Status::kResourceLimit:Status::kIncomplete;}
    Status prepared;
    try{prepared=runtime_.prepare_observation(verified,reference,now,p.runtime);}catch(...){release();throw;}
    if(prepared!=Status::kOk){release();return prepared;}
    if(!known){
        const auto remembered=historical_.remember(evidence.verified_signer_key_id,found->second,config_.admission_policy,now);
        if(remembered!=HistoricalVerificationCatalog::Status::Ok){release();return remembered==HistoricalVerificationCatalog::Status::ResourceLimit?Status::kResourceLimit:Status::kIncomplete;}
    }
    pending_=p;out=p.runtime;
    if(!known){
        for(uint32_t offset=0;offset<evidence.verified_signer_key_id.size();offset+=ReceivingJournal::kKeyFragmentBytes){
            auto fragment=p.entry;fragment.kind=ReceivingJournal::Kind::kHistoricalKeyFragment;
            auto& facts=fragment.facts;facts.key_id_bytes=static_cast<uint32_t>(evidence.verified_signer_key_id.size());
            facts.fragment_offset=offset;facts.fragment_length=std::min<uint32_t>(ReceivingJournal::kKeyFragmentBytes,facts.key_id_bytes-offset);
            std::copy_n(reinterpret_cast<const uint8_t*>(evidence.verified_signer_key_id.data()+offset),facts.fragment_length,facts.fragment.begin());
            uint64_t sequence{};if(journal_.append(p.journal,fragment,sequence)!=ReceivingJournal::Status::kOk){fail();return Status::kUnknown;}
        }
    }
    if(!append(*pending_,ReceivingJournal::Kind::kAdmissionPending)){fail();return Status::kUnknown;}
    return Status::kOk;
}
AdmissionParticipant::Status DurableReceivingParticipant::commit_observation(const VerifiedEvidence& evidence,
    Reservation reservation,RetainedState::RevisionRef revision) {
    if(failed_||!pending_||!reservation.token||reservation.token!=pending_->runtime.token)return Status::kUnknown;
    ReceivingOwners::OwnerHandle handle{};
    if(owners_.commit_acquire(pending_->owner,handle)!=ReceivingOwners::Status::kOk){fail();return Status::kUnknown;}
    pending_->owner_committed=true;pending_->entry.revision=revision;
    const auto status=runtime_.commit_observation_preserving_ownership(evidence,reservation,revision);
    if(status!=Status::kOk){fail();return Status::kUnknown;}
    pending_->runtime_committed=true;
    if(!append(*pending_,ReceivingJournal::Kind::kOwnerAcquire)){fail();return Status::kUnknown;}
    return Status::kOk;
}
bool DurableReceivingParticipant::finalize_observation(Reservation reservation)noexcept {
    if(failed_||!pending_||!reservation.token||reservation.token!=pending_->runtime.token||!pending_->runtime_committed)return false;
    LocalV2Replay::Snapshot current{};bool committed=false;
    if(replay_.inspect(current)==LocalV2Replay::InspectionStatus::Ok)
        for(const auto& w:current.watermarks)if(w.used&&w.signer==pending_->entry.signer&&w.committed&&
            w.epoch==pending_->entry.producer_epoch&&w.sequence==pending_->entry.producer_sequence)committed=true;
    if(!committed||!append(*pending_,ReceivingJournal::Kind::kAdmissionCommitted)){fail();return false;}
    if(!runtime_.finalize_observation(reservation)||journal_.cancel(pending_->journal)!=ReceivingJournal::Status::kOk){fail();return false;}
    pending_.reset();return true;
}
void DurableReceivingParticipant::cancel_exec(Reservation reservation)noexcept {
    if(!pending_||!reservation.token||reservation.token!=pending_->runtime.token)return;
    if(failed_||replay_consumed(*pending_)||pending_->owner_committed||pending_->runtime_committed){fail();return;}
    if(!append(*pending_,ReceivingJournal::Kind::kAdmissionCancelled)){fail();return;}
    runtime_.cancel_exec(pending_->runtime);
    if(owners_.cancel(pending_->owner)!=ReceivingOwners::Status::kOk||journal_.cancel(pending_->journal)!=ReceivingJournal::Status::kOk){fail();return;}
    pending_.reset();
}
AdmissionParticipant::Status DurableReceivingParticipant::confirm_prior_admission(const VerifiedEvidence& evidence,
    const RetainedState::SignerId& signer,const Digest& payload)const noexcept {
    if(failed_||pending_||!selected_matches())return Status::kUnknown;
    HistoricalVerificationCatalog::View historical{};
    const auto key=keys_.find(evidence->verified_signer_key_id);
    if(key==keys_.end()||!historical_.find(evidence->verified_signer_key_id,historical)||historical.public_key!=key->second||
        signer!=hash(evidence->verified_signer_key_id)||payload!=hash(evidence->raw_payload))return Status::kUnknown;
    for(const auto& w:selected_->binding().replay.watermarks)
        if(w.used&&w.committed&&w.signer==signer&&(evidence->producer_epoch<w.epoch||
            (evidence->producer_epoch==w.epoch&&evidence->producer_sequence<=w.sequence)))return Status::kOk;
    ReceivingJournal::Entry prepared{};bool has_pending=false,has_owner=false;
    for(auto sequence=journal_.first_sequence();sequence<journal_.next_sequence();++sequence){
        ReceivingJournal::Entry e{};if(journal_.read(sequence,e)!=ReceivingJournal::Status::kOk)return Status::kUnknown;
        if(e.signer!=signer||e.producer_epoch!=evidence->producer_epoch||e.producer_sequence!=evidence->producer_sequence||e.payload_digest!=payload)continue;
        if(e.facts.configuration!=config_.context.configuration||e.facts.model!=config_.context.model||e.facts.public_key!=historical.public_key)return Status::kUnknown;
        if(e.kind==ReceivingJournal::Kind::kAdmissionPending){prepared=e;has_pending=true;has_owner=false;continue;}
        if(!has_pending||e.transaction!=prepared.transaction)continue;
        if(!same_reference(e.evidence,prepared.evidence)||e.facts!=prepared.facts)return Status::kUnknown;
        if(e.kind==ReceivingJournal::Kind::kAdmissionCancelled){has_pending=false;continue;}
        if(e.kind==ReceivingJournal::Kind::kAdmissionUnknown)return Status::kUnknown;
        if(e.kind==ReceivingJournal::Kind::kOwnerAcquire){
            if(e.owner!=ReceivingJournal::Owner::kAssessmentWork||e.owner_id!=assessment_id(config_.context,signer,e.producer_epoch,e.producer_sequence,payload))return Status::kUnknown;
            has_owner=true;
        }
        if(e.kind==ReceivingJournal::Kind::kAdmissionCommitted)return has_owner?Status::kOk:Status::kUnknown;
    }
    return Status::kUnknown;
}
} // namespace kargus::assess
