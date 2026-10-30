#include "kargus/assess/durable_receiving.hpp"
#include "kargus/assess/assessment_completion_log.hpp"
#include "kargus/assess/observation_clock.hpp"
#include "blake3.h"

#include <algorithm>
#include <charconv>
#include <limits>
#include <vector>

namespace kargus::assess {
namespace {
using Entry=ReceivingJournal::Entry;
using Kind=ReceivingJournal::Kind;
using Status=ReceiverCheckpoint::Status;
using Digest=LocalV2Replay::Digest;
Digest digest(std::span<const uint8_t> data){
    Digest out{};blake3_hasher h;blake3_hasher_init(&h);blake3_hasher_update(&h,data.data(),data.size());
    blake3_hasher_finalize(&h,out.data(),out.size());return out;
}
Digest digest(std::string_view text){return digest(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()),text.size()));}
bool same_revision(RetainedState::RevisionRef a,RetainedState::RevisionRef b){
    return a.slot==b.slot&&a.generation==b.generation&&a.reserved==b.reserved;
}
bool same_facts(Entry a,Entry b){
    const auto clear=[](Entry& e){e.facts.key_id_bytes=0;e.facts.fragment_offset=0;e.facts.fragment_length=0;e.facts.fragment.fill(0);};
    clear(a);clear(b);
    return a.transaction==b.transaction&&a.evidence.absolute_offset==b.evidence.absolute_offset&&
        a.evidence.generation==b.evidence.generation&&a.evidence.length==b.evidence.length&&a.evidence.digest==b.evidence.digest&&
        a.signer==b.signer&&a.producer_epoch==b.producer_epoch&&a.producer_sequence==b.producer_sequence&&
        a.observed_boottime_ns==b.observed_boottime_ns&&a.payload_digest==b.payload_digest&&a.facts==b.facts;
}
bool anchor(const ProcessIdentity& identity,RetainedState::Anchor& out){
    out={};const auto& boot=identity.host_boot_uuid;if(boot.size()!=36)return false;
    size_t j=0;for(size_t i=0;i<36;){
        if(i==8||i==13||i==18||i==23){if(boot[i++]!='-')return false;continue;}
        unsigned byte{};const auto parsed=std::from_chars(boot.data()+i,boot.data()+i+2,byte,16);
        if(parsed.ec!=std::errc{}||parsed.ptr!=boot.data()+i+2)return false;
        out.host_boot_id[j++]=static_cast<uint8_t>(byte);i+=2;
    }
    uint64_t cgroup{};const auto& text=identity.cgroup_uuid;
    const auto parsed=std::from_chars(text.data(),text.data()+text.size(),cgroup);
    if(text.empty()||parsed.ec!=std::errc{}||parsed.ptr!=text.data()+text.size()||!cgroup)return false;
    for(size_t i=0;i<8;++i)out.cgroup_id[i]=static_cast<uint8_t>(cgroup>>(8*i));
    out.birth_boottime_ns=identity.birth_boottime_ns;out.host_pid=identity.host_pid;out.mount_namespace_id=identity.mount_namespace_id;
    return out.birth_boottime_ns&&out.host_pid&&out.mount_namespace_id;
}
Status retained_status(RetainedState::Status status){
    return status==RetainedState::Status::kResourceLimit?Status::ResourceLimit:Status::Inconsistent;
}
// Cold imports mutate only unpublished memory. Existing archive/replay files
// and pin counters are read-only throughout; a failed import is disposable.
Status apply(ReceiverCheckpoint::Parts& p,const VerifiedEvidence& verified,const Entry& entry,
    RuntimeReceivingParticipant::RestoreReservation work,const RecoveryContext& context,
    const RuntimeReceivingParticipant::CommittedReleaseProof* released = nullptr) {
    const auto& evidence=verified.get();
    RetainedState::EvidenceRef reference{};reference.append_log_offset=entry.evidence.absolute_offset;
    reference.archive_generation=entry.evidence.generation;reference.length=entry.evidence.length;
    reference.digest=entry.evidence.digest;reference.producer_epoch=entry.producer_epoch;reference.sequence=entry.producer_sequence;
    ProcessIdentity identity;bool valid=false;
    const auto inspect=[&](const auto& event){
        identity={event.host_boot_uuid,event.cgroup_uuid,event.birth_time_ns,event.host_pid,event.mnt_ns_id};
        valid=event.host_boot_uuid==std::string_view(context.boot.data(),context.boot.size())&&
            event.observed_time_ns==entry.observed_boottime_ns&&event.birth_time_ns<=event.event_time_ns&&
            event.event_time_ns&&event.event_time_ns<=event.observed_time_ns&&
            event.observed_time_ns<=event.receive_time_ns&&event.receive_time_ns<=event.process_time_ns&&
            event.process_time_ns<=entry.facts.prepared_boottime_ns&&
            entry.facts.prepared_boottime_ns<event.validity_time_ns&&observation_fresh_at(event,entry.facts.prepared_boottime_ns);
    };
    if(evidence.exec_payload)inspect(*evidence.exec_payload);
    else if(evidence.connect_payload)inspect(*evidence.connect_payload);
    else if(evidence.file_payload)inspect(*evidence.file_payload);
    else if(evidence.lifecycle_payload)inspect(*evidence.lifecycle_payload);
    else return Status::Corrupt;
    RetainedState::Anchor process{};if(!valid||!anchor(identity,process))return Status::Corrupt;
    ReceivingOwners::ClaimInput claim{};claim.archive=entry.evidence;claim.signer_id=entry.signer;
    claim.producer_epoch=entry.producer_epoch;claim.producer_sequence=entry.producer_sequence;claim.payload_digest=entry.payload_digest;
    ReceivingOwners::Reservation ownership{};
    const auto reserved=p.owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
        DurableReceivingParticipant::assessment_id(context,entry.signer,entry.producer_epoch,entry.producer_sequence,entry.payload_digest),claim,ownership);
    if(reserved!=ReceivingOwners::Status::kOk)return reserved==ReceivingOwners::Status::kResourceLimit?Status::ResourceLimit:Status::Inconsistent;
    const auto refuse=[&](Status s){(void)p.owners.cancel(ownership);return s;};
    const auto now=entry.facts.prepared_boottime_ns;RetainedState::RevisionRef revision{};
    if(evidence.exec_payload){
        bool incomplete{};const auto prior=p.retained.lifetime_context_incomplete(process,incomplete);
        if(prior!=RetainedState::Status::kOk&&prior!=RetainedState::Status::kNotFound)return refuse(Status::Inconsistent);
        incomplete=incomplete||evidence.exec_payload->traversal_uncertainty||evidence.exec_payload->parent_identity_incomplete;
        if(incomplete)p.work.mark_unknown();
        RetainedState::ExecInput input{};input.anchor=process;input.resource_key=evidence.exec_payload->binary_path;
        input.observed_boottime_ns=entry.observed_boottime_ns;input.evidence=reference;input.signer_id=entry.signer;
        input.archive_reference_owned=true;input.context_incomplete=incomplete;RetainedState::Reservation prepared{};
        const auto status=p.retained.prepare_exec(input,now,prepared);
        if(status!=RetainedState::Status::kOk)return refuse(retained_status(status));
        const auto committed=p.retained.commit_exec(prepared,revision);
        if(committed!=RetainedState::Status::kOk){(void)p.retained.cancel_exec(prepared);return refuse(retained_status(committed));}
    }else if(evidence.lifecycle_payload&&evidence.lifecycle_payload->is_exit()){
        const auto& event=*evidence.lifecycle_payload;
        if(event.child_pid&&event.child_pid!=event.host_pid)return refuse(Status::Corrupt);
        RetainedState::ExitReservation prepared{};const auto status=p.retained.prepare_exit(process,event.event_time_ns,now,true,prepared);
        if(status!=RetainedState::Status::kOk)return refuse(retained_status(status));
        if(p.retained.commit_exit(prepared)!=RetainedState::Status::kOk)return refuse(Status::Inconsistent);
    }else{
        std::array<RetainedState::LifetimeObservation,2> observations{};observations[0]={process,entry.observed_boottime_ns};size_t count=1;
        if(evidence.lifecycle_payload&&evidence.lifecycle_payload->is_fork()){
            const auto& event=*evidence.lifecycle_payload;
            ProcessIdentity child{event.child_host_boot_uuid,event.child_cgroup_uuid,event.child_birth_time_ns,event.child_host_pid,event.child_mnt_ns_id};
            if(!event.has_child_anchor||event.child_host_boot_uuid!=event.host_boot_uuid||event.child_pid!=event.child_host_pid||
               event.child_host_pid==event.host_pid||event.child_birth_time_ns<event.birth_time_ns||
               event.child_birth_time_ns>event.event_time_ns||!anchor(child,observations[1].anchor))return refuse(Status::Corrupt);
            observations[1].observed_boottime_ns=entry.observed_boottime_ns;count=2;
        }
        bool incomplete{};RetainedState::LifetimeReservation prepared{};
        const auto status=p.retained.prepare_lifetimes(std::span<const RetainedState::LifetimeObservation>(observations.data(),count),now,incomplete,prepared);
        if(status!=RetainedState::Status::kOk)return refuse(retained_status(status));
        if(p.retained.commit_lifetimes(prepared)!=RetainedState::Status::kOk)return refuse(Status::Inconsistent);
        if(incomplete)p.work.mark_unknown();
    }
    if(!same_revision(revision,entry.revision))return refuse(Status::Inconsistent);
    const auto staged=p.work.restore_admitted_work(work,verified,reference,revision,now,released);
    if(staged!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk)
        return refuse(staged==RuntimeReceivingParticipant::WorkCheckpointStatus::kResourceLimit?Status::ResourceLimit:Status::Inconsistent);
    ReceivingOwners::OwnerHandle owner{};
    return p.owners.commit_acquire(ownership,owner)==ReceivingOwners::Status::kOk?Status::Ok:Status::Inconsistent;
}
} // namespace

ReceiverCheckpoint::Status ReceiverCheckpoint::restore_admission_records(const ReceivingJournal& journal,
    const RecoveryBinding& binding,const LocalV2Replay::Snapshot& current,
    RuntimeReceivingParticipant::RestoreReservation work,uint64_t now,std::span<uint8_t> scratch,
    ArchivePinPlan& releases,AssessmentCompletionLog* validated_assessments) {
    if(journal.first_sequence()!=binding.journal_cut+1)return Status::BindingMismatch;
    if(!releases.empty())return Status::Invalid;
    // A checksum-valid pin decision is not proof of completed assessment.
    // Validate the complete supported release set before any archive mutation.
    size_t release_count=0;
    for(auto seq=journal.first_sequence();seq<journal.next_sequence();++seq){
        Entry row{};if(journal.read(seq,row)!=ReceivingJournal::Status::kOk)return Status::Corrupt;
        if(row.kind!=Kind::kOwnerPinsTransition)continue;
        if(!validated_assessments)return Status::JournalTailRequired;
        if(row.owner!=ReceivingJournal::Owner::kAssessmentWork||
           row.pin_transition.operation!=Entry::PinTransition::Operation::kRelease)return Status::JournalTailRequired;
        if(row.facts.configuration!=config_.context.configuration||row.facts.model!=config_.context.model||
           row.pin_transition.transition_boottime_ns>now||
           row.facts.prepared_boottime_ns<binding.replay.validated_time_floor)return Status::BindingMismatch;
        if(release_count==config_.reconciliation_byte_limit/sizeof(ArchivePinChange))return Status::ResourceLimit;
        ++release_count;
    }
    releases.reserve(release_count);
    for(auto seq=journal.first_sequence();seq<journal.next_sequence();++seq){
        Entry row{};if(journal.read(seq,row)!=ReceivingJournal::Status::kOk)return Status::Corrupt;
        if(row.kind==Kind::kOwnerPinsTransition)releases.push_back({row.pin_transition.cause_sequence,seq,
            row.evidence,row.pin_transition.expected_pins,row.pin_transition.resulting_pins});
    }
    std::sort(releases.begin(),releases.end(),[](const auto& a,const auto& b){return a.cause<b.cause;});
    for(size_t n=1;n<releases.size();++n)if(releases[n-1].cause==releases[n].cause)return Status::Corrupt;
    if(!releases.empty()){
        struct Proof {ReceiverCheckpoint* self;const ReceivingJournal* journal;const RecoveryBinding* binding;
            const ArchivePinPlan* releases;size_t matched{};bool valid{true};};
        Proof proof{this,&journal,&binding,&releases};
        const auto validate=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt& receipt){
            auto& p=*static_cast<Proof*>(raw);
            const auto found=std::lower_bound(p.releases->begin(),p.releases->end(),receipt.commit_journal_sequence,
                [](const ArchivePinChange& a,uint64_t seq){return a.cause<seq;});
            if(found==p.releases->end()||found->cause!=receipt.commit_journal_sequence)return true;
            Entry row{};
            const auto fail=[&](){p.valid=false;return false;};
            if(p.journal->read(found->sequence,row)!=ReceivingJournal::Status::kOk)return fail();
            const auto& id=value.identity;const auto& pin=row.pin_transition;
            const auto same_archive=[](const EvidenceArchive::ArchiveRef& a,const EvidenceArchive::ArchiveRef& b){
                return a.absolute_offset==b.absolute_offset&&a.generation==b.generation&&a.length==b.length&&a.digest==b.digest;
            };
            if(id.context!=p.self->config_.context||row.signer!=id.signer||row.payload_digest!=id.payload||
               row.producer_epoch!=id.epoch||row.producer_sequence!=id.sequence||
               row.facts.prepared_boottime_ns!=id.evaluation_boottime_ns||!same_archive(row.evidence,id.archive)||
               !same_revision(row.revision,id.revision)||pin.cause_digest!=receipt.record_digest||
               pin.transition_boottime_ns<receipt.completed_boottime_ns||
               row.owner_id!=DurableReceivingParticipant::assessment_id(p.self->config_.context,id.signer,id.epoch,id.sequence,id.payload))return fail();
            EvidenceArchive::RecordView record{};
            if(p.self->archive_.inspect(row.evidence,record)!=EvidenceArchive::Status::kOk||
               row.observed_boottime_ns!=record.observed_boottime_ns)return fail();
            if(pin.previous_sequence>p.binding->journal_cut){
                Entry previous{};
                if(p.journal->read(pin.previous_sequence,previous)!=ReceivingJournal::Status::kOk||
                   previous.kind!=Kind::kOwnerAcquire||previous.owner!=row.owner||previous.owner_id!=row.owner_id||
                   !same_archive(previous.evidence,row.evidence)||!same_revision(previous.revision,row.revision)||
                   previous.signer!=row.signer||previous.payload_digest!=row.payload_digest||
                   previous.producer_epoch!=row.producer_epoch||previous.producer_sequence!=row.producer_sequence)return fail();
            }else{
                // The selected checkpoint must own this exact claim. A hidden
                // old journal sequence is not a verifiable predecessor.
                ReceivingOwners::OwnerView owner{};
                if(pin.previous_sequence||p.self->parts_.owners.find_named(ReceivingOwners::OwnerKind::kAssessmentWork,row.owner_id,owner)!=ReceivingOwners::Status::kOk||
                   !same_archive(owner.claim.archive,row.evidence)||owner.claim.signer_id!=row.signer||
                   owner.claim.producer_epoch!=row.producer_epoch||owner.claim.producer_sequence!=row.producer_sequence||
                   !owner.claim.payload_digest_available||owner.claim.payload_digest!=row.payload_digest||
                   (owner.claim.revision?!same_revision(*owner.claim.revision,row.revision):!same_revision(row.revision,{})))return fail();
            }
            ++p.matched;return true;
        };
        const auto checked=validated_assessments->visit_stored(validate,&proof);
        if(checked!=AssessmentCompletionLog::Status::Ok||!proof.valid||proof.matched!=releases.size())return Status::Corrupt;
    }
    // After every cause has validated, find exact released admissions without
    // staging the whole historical log as concurrent pinned work.
    std::sort(releases.begin(),releases.end(),[](const auto& a,const auto& b){return a.reference.absolute_offset<b.reference.absolute_offset;});
    for(size_t n=1;n<releases.size();++n)if(releases[n-1].reference.absolute_offset==releases[n].reference.absolute_offset)return Status::Corrupt;
    auto expected=binding.replay;
    struct Transaction {
        Entry first{},pending{},owner{};
        std::array<uint8_t,32> key{};uint32_t key_bytes{};
        bool active{},prepared{},owned{};
    } transaction;
    for(auto sequence=journal.first_sequence();sequence<journal.next_sequence();++sequence){
        Entry row{};if(journal.read(sequence,row)!=ReceivingJournal::Status::kOk)return Status::Corrupt;
        if(row.facts.configuration!=config_.context.configuration||row.facts.model!=config_.context.model||
            row.facts.prepared_boottime_ns>now||row.facts.prepared_boottime_ns<binding.replay.validated_time_floor)return Status::BindingMismatch;
        if(validated_assessments&&(row.kind==Kind::kAssessmentResultFragment||row.kind==Kind::kAssessmentResultCommitted)){
            // The complete typed result log has already validated every group,
            // original admission and context transition. Never skip a group
            // inside a still-incomplete primary admission transaction.
            if(transaction.active)return Status::Corrupt;
            continue;
        }
        if(row.kind==Kind::kOwnerPinsTransition){
            if(transaction.active)return Status::Corrupt;
            if(row.pin_transition.operation==ReceivingJournal::Entry::PinTransition::Operation::kRelease){
                if(row.owner==ReceivingJournal::Owner::kAssessmentWork){
                    ReceivingOwners::OwnerView view{};
                    uint32_t expected_pins{};
                    if(parts_.owners.find_named(ReceivingOwners::OwnerKind::kAssessmentWork,row.owner_id,view)!=ReceivingOwners::Status::kOk||
                       parts_.owners.expected_pin_count(row.evidence,expected_pins)!=ReceivingOwners::Status::kOk||
                       expected_pins!=row.pin_transition.expected_pins)return Status::Inconsistent;
                    struct HeadMatcher {
                        const EvidenceArchive::ArchiveRef* ref;
                        const ObservationAssessmentWork* match{};
                    } matcher{&row.evidence};
                    const auto find_head=[](void* raw,const ObservationAssessmentWork& candidate)noexcept{
                        auto& m=*static_cast<HeadMatcher*>(raw);
                        if(!m.match&&candidate.evidence.append_log_offset==m.ref->absolute_offset&&
                           candidate.evidence.archive_generation==m.ref->generation&&
                           candidate.evidence.length==m.ref->length&&
                           candidate.evidence.digest==m.ref->digest)m.match=&candidate;
                        return true;
                    };
                    if(parts_.work.visit_work(find_head,&matcher,&work)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk||!matcher.match)return Status::Inconsistent;
                    if(!parts_.work.restore_staged_count_||parts_.work.work_[0].get()!=matcher.match)return Status::Inconsistent;
                    EvidenceArchive::RecordView record{};
                    if(archive_.inspect(row.evidence,record)!=EvidenceArchive::Status::kOk)return Status::Corrupt;
                    if(record.pins!=row.pin_transition.expected_pins&&record.pins!=row.pin_transition.resulting_pins)return Status::Corrupt;
                    ReceivingOwners::Reservation res{};
                    if(parts_.owners.prepare_release(view.handle,[](void*,const ReceivingOwners::OwnerView&)noexcept{return true;},nullptr,res)!=ReceivingOwners::Status::kOk)return Status::Inconsistent;
                    // Keep archive metadata unchanged until the entire shared
                    // cut, including later admissions and analytics, validates.
                    if(parts_.owners.commit_release(res)!=ReceivingOwners::Status::kOk)return Status::Unknown;
                    if(const auto* exit=std::get_if<ParsedLifecycle>(&matcher.match->observation);exit&&exit->is_exit()){
                        const auto retired=parts_.graph.retire_archived_exit(matcher.match->identity,exit->event_time_ns,
                            &RuntimeReceivingParticipant::canonical_exit_history_retained,&parts_.work);
                        if(retired==ProjectionRetirementStatus::kBusy||retired==ProjectionRetirementStatus::kInvalidCausality)
                            return Status::Inconsistent;
                    }
                    if(parts_.work.retire_work_after_owner_release(matcher.match,&work)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk)return Status::Inconsistent;
                }
            }
            continue;
        }
        if(!transaction.active){
            if(row.transaction!=sequence)return Status::Corrupt;
            transaction={};transaction.active=true;transaction.first=row;
        }
        if(!same_facts(row,transaction.first))return Status::Corrupt;
        if(row.kind==Kind::kHistoricalKeyFragment){
            // The qualified signed-wire contract admits exactly32 lower-hex
            // characters; the generic journal codec does not relax that schema.
            if(transaction.prepared||row.facts.key_id_bytes!=32||row.facts.fragment_offset!=transaction.key_bytes||
               row.facts.fragment_length>transaction.key.size()-transaction.key_bytes)return Status::Corrupt;
            std::copy_n(row.facts.fragment.begin(),row.facts.fragment_length,transaction.key.begin()+transaction.key_bytes);
            transaction.key_bytes+=row.facts.fragment_length;continue;
        }
        if(row.kind==Kind::kAdmissionPending){
            if(transaction.prepared||!same_revision(row.revision,{}))return Status::Corrupt;
            HistoricalVerificationCatalog::View historical{};
            if(transaction.key_bytes){
                if(transaction.key_bytes!=32||digest(transaction.key)!=row.signer)return Status::Corrupt;
                const std::string_view key(reinterpret_cast<const char*>(transaction.key.data()),transaction.key_bytes);
                const auto remembered=parts_.historical.remember(key,row.facts.public_key,row.facts.policy,row.facts.prepared_boottime_ns);
                if(remembered!=HistoricalVerificationCatalog::Status::Ok&&remembered!=HistoricalVerificationCatalog::Status::AlreadyKnown)return Status::Inconsistent;
            }
            if(!parts_.historical.find_signer(row.signer,historical)||historical.public_key!=row.facts.public_key)return Status::Inconsistent;
            transaction.pending=row;transaction.prepared=true;continue;
        }
        if(row.kind==Kind::kAdmissionUnknown)return Status::Unknown;
        if(!transaction.prepared)return Status::Corrupt;
        if(row.kind==Kind::kAdmissionCancelled){
            if(transaction.owned||!same_revision(row.revision,{}))return Status::Corrupt;
            transaction={};continue;
        }
        if(row.kind==Kind::kOwnerAcquire){
            if(transaction.owned||row.owner!=ReceivingJournal::Owner::kAssessmentWork||
               row.owner_id!=DurableReceivingParticipant::assessment_id(config_.context,row.signer,row.producer_epoch,row.producer_sequence,row.payload_digest))return Status::Corrupt;
            transaction.owner=row;transaction.owned=true;continue;
        }
        if(row.kind!=Kind::kAdmissionCommitted)return Status::JournalTailRequired;
        if(!transaction.owned||!same_revision(row.revision,transaction.owner.revision))return Status::Corrupt;
        HistoricalVerificationCatalog::View historical{};
        if(!parts_.historical.find_signer(row.signer,historical))return Status::Inconsistent;
        size_t length{};if(archive_.read_into(row.evidence,scratch,length)!=EvidenceArchive::Status::kOk||length!=row.evidence.length)return Status::Corrupt;
        const auto verified=parts_.historical.verify_archived(scratch.first(length),historical.key_id);
        if(!verified||(*verified)->producer_epoch!=row.producer_epoch||(*verified)->producer_sequence!=row.producer_sequence||
           digest((*verified)->raw_payload)!=row.payload_digest||digest((*verified)->verified_signer_key_id)!=row.signer)return Status::Corrupt;
        auto* watermark=static_cast<LocalV2Replay::Watermark*>(nullptr);
        for(auto& w:expected.watermarks)if(w.used&&w.signer==row.signer){watermark=&w;break;}
        if(!watermark){for(auto& w:expected.watermarks)if(!w.used){watermark=&w;w.used=true;w.signer=row.signer;++expected.used_domains;break;}}
        if(!watermark||watermark->generation==std::numeric_limits<uint64_t>::max()||row.producer_epoch<watermark->epoch||
            (row.producer_epoch==watermark->epoch&&row.producer_sequence<=watermark->sequence))return Status::Inconsistent;
        ++watermark->generation;watermark->epoch=row.producer_epoch;watermark->sequence=row.producer_sequence;
        watermark->payload=row.payload_digest;watermark->committed=true;watermark->pending_records=0;
        const auto receipt=replay_.inspect_receipt(row.signer,row.producer_epoch,row.producer_sequence,row.payload_digest);
        if(receipt==LocalV2Replay::ReceiptInspection::Pending||receipt==LocalV2Replay::ReceiptInspection::Unavailable)return Status::Unknown;
        if(receipt!=LocalV2Replay::ReceiptInspection::Committed&&receipt!=LocalV2Replay::ReceiptInspection::NotRetained)return Status::Inconsistent;
        // Aged-out identities still require the complete journal chain and exact
        // final generation/HWM agreement below; absence alone proves nothing.
        const auto released=std::lower_bound(releases.begin(),releases.end(),row.evidence.absolute_offset,
            [](const ArchivePinChange& a,uint64_t offset){return a.reference.absolute_offset<offset;});
        Status applied;
        if(released!=releases.end()&&released->reference.absolute_offset==row.evidence.absolute_offset){
            Entry release{};
            if(released->sequence<=sequence||journal.read(released->sequence,release)!=ReceivingJournal::Status::kOk||
               release.evidence.generation!=row.evidence.generation||release.evidence.length!=row.evidence.length||
               release.evidence.digest!=row.evidence.digest)return Status::Corrupt;
            const RuntimeReceivingParticipant::CommittedReleaseProof proof(work,release.evidence);
            applied=apply(parts_,*verified,row,work,config_.context,&proof);
        }else applied=apply(parts_,*verified,row,work,config_.context);
        if(applied!=Status::Ok)return applied;
        transaction={};
    }
    if(transaction.active)return Status::Unknown;
    if(expected.used_domains!=current.used_domains)return Status::Inconsistent;
    for(const auto& w:expected.watermarks){
        if(!w.used)continue;
        const LocalV2Replay::Watermark* actual=nullptr;
        for(const auto& row:current.watermarks)if(row.used&&row.signer==w.signer){actual=&row;break;}
        if(!actual||*actual!=w)return Status::Inconsistent;
    }
    return Status::Ok;
}
} // namespace kargus::assess
