#include "kargus/assess/receiver_checkpoint.hpp"
#include "kargus/assess/assessment_completion_log.hpp"
#include "kargus/assess/assessment_publication.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include "kargus/assess/durable_receiving.hpp"
#include "blake3.h"
#include <algorithm>
#include <charconv>
#include <iostream>
#include <limits>
#include <memory>
#include <type_traits>

namespace kargus::assess {
namespace {
using Status=ReceiverCheckpoint::Status;
using Write=ReceivingCheckpoint::Write;
using Read=ReceivingCheckpoint::Read;
constexpr std::array<uint8_t,8> magic{'K','R','E','C','C','U','T','1'};
constexpr uint64_t binding_bytes=3241, header_bytes=116;
constexpr uint64_t assessment_binding_bytes=116;
constexpr size_t sections=7;
struct Slice {
    Write write{};Read read{};void* context{};uint64_t remaining{};
    static bool put(void* raw,std::span<const uint8_t> bytes){
        auto& s=*static_cast<Slice*>(raw);
        if(!s.write || bytes.size()>s.remaining || !s.write(s.context,bytes))return false;
        s.remaining-=bytes.size();return true;
    }
    static bool take(void* raw,std::span<uint8_t> bytes){
        auto& s=*static_cast<Slice*>(raw);
        if(!s.read || bytes.size()>s.remaining || !s.read(s.context,bytes))return false;
        s.remaining-=bytes.size();return true;
    }
};
// Explicit widths; native struct padding and bool representations never persist.
struct Wire {
    Slice& s;bool reading;
    bool bytes(std::span<uint8_t> value){return reading?Slice::take(&s,value):Slice::put(&s,value);}
    bool number(uint64_t& value,size_t width){
        std::array<uint8_t,8> bytes{};
        if(!reading)for(size_t i=0;i<width;++i)bytes[i]=static_cast<uint8_t>(value>>(8*i));
        if(!this->bytes({bytes.data(),width}))return false;
        if(reading){value=0;for(size_t i=0;i<width;++i)value|=uint64_t{bytes[i]}<<(8*i);}
        return true;
    }
    bool u32(uint32_t& value){uint64_t v=value;if(!number(v,4))return false;value=static_cast<uint32_t>(v);return true;}
    bool u64(uint64_t& value){return number(value,8);}
    bool flag(bool& value){uint64_t v=value?1:0;if(!number(v,1)||v>1)return false;value=v!=0;return true;}
    bool boot(std::array<char,36>& value){return bytes({reinterpret_cast<uint8_t*>(value.data()),value.size()});}
};
bool binding_wire(Wire& w,RecoveryBinding& b){
    if(!w.u32(b.version)||!w.boot(b.context.boot)||!w.bytes(b.context.configuration)||!w.bytes(b.context.model)||
       !w.u64(b.checkpoint_generation)||!w.u64(b.journal_cut)||!w.boot(b.replay.boot)||
       !w.bytes(b.replay.mapping_digest)||!w.bytes(b.replay.records_digest)||!w.u64(b.replay.validated_time_floor)||
       !w.u32(b.replay.used_domains)||!w.flag(b.replay.history_incomplete))return false;
    for(auto& row:b.replay.watermarks)
        if(!w.bytes(row.signer)||!w.bytes(row.payload)||!w.u64(row.epoch)||!w.u64(row.sequence)||
           !w.u64(row.generation)||!w.u32(row.pending_records)||!w.flag(row.used)||!w.flag(row.committed))return false;
    return true;
}
template<class Binding> bool assessment_binding_wire(Wire& w,Binding& b){
    uint32_t version=1;
    return w.u32(version)&&version==1&&w.u64(b.prefix.generation)&&w.u64(b.prefix.journal_cut)&&
        w.u64(b.prefix.payload_bytes)&&w.bytes(b.prefix.digest)&&w.u64(b.published_sequence)&&
        w.u64(b.evaluation_time)&&w.u64(b.result_count)&&w.bytes(b.context);
}
bool header_wire(Wire& w,uint64_t& total,uint64_t& snapshot,std::array<uint64_t,sections>& lengths,uint32_t& version){
    auto mark=magic;uint32_t count=sections;
    if(!w.bytes(mark)||mark!=magic||!w.u32(version)||(version!=1&&version!=2)||!w.u32(count)||count!=sections||
       !w.u64(total)||!w.u64(snapshot))return false;
    for(size_t i=0;i<sections;++i){uint32_t id=static_cast<uint32_t>(i+1);
        if(!w.u32(id)||id!=i+1||!w.u64(lengths[i])||lengths[i]==0)return false;}
    return true;
}
bool add(uint64_t& total,uint64_t value,uint64_t limit){
    if(total>limit||value>limit-total)return false;
    total+=value;
    return true;
}
LocalV2Replay::Digest digest(std::span<const uint8_t> bytes){
    LocalV2Replay::Digest result{};blake3_hasher h;blake3_hasher_init(&h);
    blake3_hasher_update(&h,bytes.data(),bytes.size());blake3_hasher_finalize(&h,result.data(),result.size());return result;
}
bool boot_id(std::string_view text,std::array<uint8_t,16>& out){
    out={};if(text.size()!=36)return false;
    size_t j=0;
    for(size_t i=0;i<36;){
        if(i==8||i==13||i==18||i==23){if(text[i++]!='-')return false;continue;}
        unsigned value{};auto parsed=std::from_chars(text.data()+i,text.data()+i+2,value,16);
        if(parsed.ec!=std::errc{}||parsed.ptr!=text.data()+i+2)return false;
        out[j++]=static_cast<uint8_t>(value);i+=2;
    }
    return true;
}
bool coherent(const ReceiverCheckpoint::Config& c){
    std::array<uint8_t,16> boot{};
    return boot_id({c.context.boot.data(),c.context.boot.size()},boot)&&boot==c.analytical.boot_id&&
        c.byte_limit>=header_bytes+binding_bytes&&c.graph_byte_limit&&c.work_byte_limit&&c.reconciliation_byte_limit;
}
bool anchor(const ProcessIdentity& identity,RetainedState::Anchor& out){
    out={};if(!boot_id(identity.host_boot_uuid,out.host_boot_id))return false;
    uint64_t cgroup{};auto parsed=std::from_chars(identity.cgroup_uuid.data(),identity.cgroup_uuid.data()+identity.cgroup_uuid.size(),cgroup);
    if(parsed.ec!=std::errc{}||parsed.ptr!=identity.cgroup_uuid.data()+identity.cgroup_uuid.size()||cgroup==0)return false;
    for(size_t i=0;i<8;++i)out.cgroup_id[i]=static_cast<uint8_t>(cgroup>>(8*i));
    out.host_pid=identity.host_pid;out.birth_boottime_ns=identity.birth_boottime_ns;out.mount_namespace_id=identity.mount_namespace_id;return true;
}
std::string entity(const ProcessIdentity& id){
    return "proc:v1:"+id.host_boot_uuid+":"+id.cgroup_uuid+":"+std::to_string(id.birth_boottime_ns)+":"+
        std::to_string(id.host_pid)+":"+std::to_string(id.mount_namespace_id);
}
bool same_ref(const RetainedState::EvidenceRef& a,const EvidenceArchive::ArchiveRef& b){
    return a.append_log_offset==b.absolute_offset&&a.archive_generation==b.generation&&a.length==b.length&&a.digest==b.digest;
}
bool same_ref(const EvidenceArchive::ArchiveRef& a,const EvidenceArchive::ArchiveRef& b){
    return a.absolute_offset==b.absolute_offset&&a.generation==b.generation&&a.length==b.length&&a.digest==b.digest;
}
bool same_revision(RetainedState::RevisionRef a,RetainedState::RevisionRef b){
    return a.slot==b.slot&&a.reserved==b.reserved&&a.generation==b.generation;
}
bool matches_work(const ObservationAssessmentWork& work,const AssessmentRecord::Identity& identity){
    const auto key=digest({reinterpret_cast<const uint8_t*>(work.verified_signer_key_id.data()),work.verified_signer_key_id.size()});
    return identity.signer==key&&identity.epoch==work.producer_epoch&&identity.sequence==work.producer_sequence&&
        identity.evaluation_boottime_ns==work.prepared_boottime_ns&&same_ref(work.evidence,identity.archive)&&
        same_revision(work.revision,identity.revision);
}
LocalAnalyticalCheckpoint::Status analytical_digest(const LocalAnalyticalCheckpoint::Config& config,
    const LocalAnalyticalCheckpoint::WindowMap& windows,const LocalAnalyticalCheckpoint::RegisterMap& registers,
    uint64_t snapshot,LocalV2Replay::Digest& out){
    out={};blake3_hasher hash;blake3_hasher_init(&hash);
    const auto collect=[](void* raw,std::span<const uint8_t> bytes){
        blake3_hasher_update(static_cast<blake3_hasher*>(raw),bytes.data(),bytes.size());return true;
    };
    const auto status=LocalAnalyticalCheckpoint::write_checkpoint(config,windows,registers,snapshot,collect,&hash);
    if(status==LocalAnalyticalCheckpoint::Status::kOk)blake3_hasher_finalize(&hash,out.data(),out.size());
    return status;
}
}
ReceiverCheckpoint::ReceiverCheckpoint(const Config& c,Parts p,EvidenceArchive& archive,LocalV2Replay& replay)
    :config_(c),parts_(p),archive_(archive),replay_(replay){}

ReceiverCheckpoint::Status ReceiverCheckpoint::reconcile(std::span<uint8_t> scratch,
    const RuntimeReceivingParticipant::RestoreReservation* prepared,uint64_t snapshot,const ArchivePinPlan* pin_plan){
    if(scratch.size()<ProtoDecoder::MAX_FRAME_SIZE)return Status::ResourceLimit;
    if(parts_.retained.recovery_time_floor()>snapshot)return Status::Inconsistent;
    if(parts_.retained.visit_owned_revisions([](void*,const RetainedState::OwnedRevisionView& revision)noexcept{
        return revision.archive_reference_owned;
    },nullptr)!=RetainedState::Status::kOk)return Status::Inconsistent;
    size_t owner_bytes{};
    struct PredictedPins {const ArchivePinPlan* plan;};PredictedPins predicted{pin_plan};
    const auto predict=[](void* raw,const EvidenceArchive::RecordView& record,uint32_t& pins)noexcept{
        const auto& plan=*static_cast<PredictedPins*>(raw)->plan;
        const auto found=std::lower_bound(plan.begin(),plan.end(),record.reference.absolute_offset,
            [](const ArchivePinChange& change,uint64_t offset){return change.reference.absolute_offset<offset;});
        if(found==plan.end()||found->reference.absolute_offset!=record.reference.absolute_offset){pins=record.pins;return true;}
        const auto& ref=found->reference;
        if(ref.generation!=record.reference.generation||ref.length!=record.reference.length||ref.digest!=record.reference.digest||
           (record.pins!=found->expected&&record.pins!=found->resulting))return false;
        pins=found->resulting;return true;
    };
    if(parts_.owners.reconcile_archive(archive_,config_.reconciliation_byte_limit,owner_bytes,
        pin_plan?+predict:nullptr,&predicted)!=ReceivingOwners::Status::kOk)
        return Status::Inconsistent;
    struct Window {const EvidenceItemView* item{};bool found{};};
    size_t count=0;
    for(const auto& [target,items]:parts_.windows){
        (void)target;if(items.size()>config_.reconciliation_byte_limit/sizeof(Window)-count)return Status::ResourceLimit;
        count+=items.size();
    }
    auto windows=std::make_unique<Window[]>(count);size_t pos=0;
    for(const auto& [target,items]:parts_.windows){(void)target;for(const auto& item:items)windows[pos++].item=&item;}
    if(count)std::sort(windows.get(),windows.get()+count,[](const auto& a,const auto& b){return a.item->evidence_id<b.item->evidence_id;});
    for(size_t i=1;i<count;++i)if(windows[i-1].item->evidence_id==windows[i].item->evidence_id)return Status::Inconsistent;
    struct WorkList {
        std::array<const ObservationAssessmentWork*,RuntimeReceivingParticipant::kWorkSlots> items{};
        std::array<bool,RuntimeReceivingParticipant::kWorkSlots> found{};size_t count{};
    } work;
    const auto visit=[](void* raw,const ObservationAssessmentWork& item)noexcept{
        auto& list=*static_cast<WorkList*>(raw);if(list.count==list.items.size())return false;list.items[list.count++]=&item;return true;
    };
    if(parts_.work.visit_work(visit,&work,prepared)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk)return Status::Inconsistent;
    struct Context {Parts& p;EvidenceArchive& archive;std::span<uint8_t> scratch;WorkList& work;Window* windows;size_t count;std::string_view boot;};
    Context ctx{parts_,archive_,scratch,work,windows.get(),count,{config_.context.boot.data(),config_.context.boot.size()}};
    const auto inspect=[](void* raw,const ReceivingOwners::OwnerView& owner)noexcept{
        try{
        auto& c=*static_cast<Context*>(raw);const auto& claim=owner.claim;
        HistoricalVerificationCatalog::View key{};
        if(!c.p.historical.find_signer(claim.signer_id,key))return false;
        size_t bytes{};EvidenceArchive::RecordView record{};
        if(c.archive.inspect(claim.archive,record)!=EvidenceArchive::Status::kOk||
           c.archive.read_into(claim.archive,c.scratch,bytes)!=EvidenceArchive::Status::kOk||bytes!=claim.archive.length)return false;
        auto verified=c.p.historical.verify_archived(c.scratch.first(bytes),key.key_id);
        if(!verified)return false;
        const auto& evidence=verified->get();
        if(evidence.payload_type!="application/vnd.kargus.local-observation.v2+proto"||
           evidence.producer_epoch!=claim.producer_epoch||evidence.producer_sequence!=claim.producer_sequence||
           (claim.payload_digest_available&&digest(evidence.raw_payload)!=claim.payload_digest))return false;
        ProcessIdentity id;std::string event_id;uint64_t observed{};
        const auto take=[&](const auto& event){id={event.host_boot_uuid,event.cgroup_uuid,event.birth_time_ns,event.host_pid,event.mnt_ns_id};event_id=event.event_id;observed=event.observed_time_ns;};
        if(evidence.exec_payload)take(*evidence.exec_payload);
        else if(evidence.file_payload)take(*evidence.file_payload);
        else if(evidence.connect_payload)take(*evidence.connect_payload);
        else if(evidence.lifecycle_payload)take(*evidence.lifecycle_payload);
        else return false;
        if(observed!=record.observed_boottime_ns||id.host_boot_uuid!=c.boot)return false;
        if(claim.revision){
            RetainedState::RevisionView revision{};RetainedState::Anchor expected{};
            if(!evidence.exec_payload||!anchor(id,expected)||c.p.retained.resolve(*claim.revision,revision)!=RetainedState::Status::kOk||
               revision.anchor!=expected||!same_ref(revision.evidence,claim.archive)||revision.signer_id!=claim.signer_id||
               revision.evidence.producer_epoch!=claim.producer_epoch||revision.evidence.sequence!=claim.producer_sequence||
               revision.observed_boottime_ns!=observed||revision.resource_key!=evidence.exec_payload->binary_path)return false;
            RetainedState::RevisionRef latest{};
            if(c.p.retained.latest_revision(expected,latest)==RetainedState::Status::kOk&&same_revision(latest,*claim.revision)){
                const auto current=c.p.graph.get_current_exec(id);
                if(current){if(current->immutable_revision_id!=std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX)+event_id||current->revision_time_ns!=observed)return false;}
                else {RetainedState::LifetimeView life{};if(c.p.retained.inspect_lifetime(expected,life)!=RetainedState::Status::kOk||!life.has_verified_exit||c.p.graph.has_node(entity(id)))return false;}
            }
        }
        if(owner.kind==ReceivingOwners::OwnerKind::kAssessmentWork){
            bool found=false;
            for(size_t i=0;i<c.work.count;++i){const auto& item=*c.work.items[i];
                if(!same_ref(item.evidence,claim.archive))continue;
                if(found||c.work.found[i]||item.verified_signer_key_id!=key.key_id||
                   item.producer_epoch!=claim.producer_epoch||item.producer_sequence!=claim.producer_sequence||
                   item.identity!=id||(claim.revision&&!same_revision(item.revision,*claim.revision)))return false;
                if(evidence.exec_payload&&!claim.revision){
                    RetainedState::RevisionView revision{};RetainedState::Anchor expected{};
                    if(item.revision.reserved!=0||!anchor(id,expected)||
                       c.p.retained.resolve(item.revision,revision)!=RetainedState::Status::kOk||
                       revision.anchor!=expected||!same_ref(revision.evidence,claim.archive)||
                       revision.signer_id!=claim.signer_id||revision.evidence.producer_epoch!=claim.producer_epoch||
                       revision.evidence.sequence!=claim.producer_sequence||revision.observed_boottime_ns!=observed||
                       revision.resource_key!=evidence.exec_payload->binary_path)return false;
                }else if(!evidence.exec_payload&&(item.revision.slot!=0||item.revision.reserved!=0||item.revision.generation!=0))return false;
                found=true;c.work.found[i]=true;
            }
            if(!found)return false;
        }
        if(c.count){
            const auto found=std::lower_bound(c.windows,c.windows+c.count,event_id,[](const Window& a,const std::string& b){return a.item->evidence_id<b;});
            if(found!=c.windows+c.count&&found->item->evidence_id==event_id){const auto& item=*found->item;
                if(item.signing_key_id!=key.key_id||item.host_identity!=id.host_boot_uuid||item.occurred_at_ns!=observed||
                   item.target_entity_id!="cgroup:"+id.cgroup_uuid||item.causal_root_id!=entity(id))return false;
                found->found=true;
            }
        }
        return true;
        }catch(...){return false;}
    };
    if(parts_.owners.visit_archive_owners(inspect,&ctx)!=ReceivingOwners::Status::kOk)return Status::Inconsistent;
    for(size_t i=0;i<work.count;++i)if(!work.found[i])return Status::Inconsistent;
    for(size_t i=0;i<count;++i)if(!windows[i].found)return Status::Inconsistent;
    const auto nodes=parts_.graph.topological_sort();
    if(nodes.size()!=parts_.graph.node_count())return Status::Inconsistent;
    for(const auto& key:nodes){const auto node=parts_.graph.get_node(key);if(!node)return Status::Inconsistent;
        if(!std::string_view(key).starts_with("proc:v1:"))continue;
        const ProcessIdentity id{node->host_boot_uuid,node->cgroup_uuid,node->birth_boottime_ns,node->host_pid,node->mnt_ns_id};
        RetainedState::Anchor a{};RetainedState::LifetimeView life{};
        if(!anchor(id,a)||parts_.retained.inspect_lifetime(a,life)!=RetainedState::Status::kOk||
           (life.has_latest_revision&&!parts_.graph.get_current_exec(id)))return Status::Inconsistent;
    }
    return Status::Ok;
}

ReceiverCheckpoint::Status ReceiverCheckpoint::save(ReceivingCheckpoint& storage,const RecoveryBinding& binding,
    uint64_t snapshot,const std::optional<ReceivingCheckpoint::Descriptor>& protected_checkpoint,
    ReceivingCheckpoint::Descriptor& out){
    return save_impl(storage,binding,snapshot,protected_checkpoint,out,nullptr);
}
ReceiverCheckpoint::Status ReceiverCheckpoint::save_impl(ReceivingCheckpoint& storage,const RecoveryBinding& binding,
    uint64_t snapshot,const std::optional<ReceivingCheckpoint::Descriptor>& protected_checkpoint,
    ReceivingCheckpoint::Descriptor& out,const AssessmentBinding* assessments){
    out={};if(state_==RecoveryState::Restoring||state_==RecoveryState::Failed||state_==RecoveryState::Unknown)return Status::Busy;
    // Admission-only snapshots cannot erase a recovered completion boundary.
    // A completion-aware combined checkpoint must bind all participants first.
    // Newly saved format2 state needs the same protection before a restart.
    if((assessments_restored_||verified_assessments_)&&!assessments)return Status::Invalid;
    if(!coherent(config_))return Status::Invalid;
    try{
    LocalV2Replay::Snapshot current{};
    if(replay_.inspect(current)!=LocalV2Replay::InspectionStatus::Ok)return Status::Unknown;
    if(binding.context!=config_.context||binding.replay!=current||binding.journal_cut==std::numeric_limits<uint64_t>::max()||snapshot==0||snapshot<current.validated_time_floor)return Status::Invalid;
    Digest marker{};marker[0]=1;
    const auto check=validate_recovery_binding(binding,config_.context,
        {binding.checkpoint_generation,binding.journal_cut,marker},{binding.journal_cut,binding.journal_cut+1,marker},current);
    if(check.code!=RecoveryValidationCode::Match)return Status::BindingMismatch;
    std::array<uint8_t,ProtoDecoder::MAX_FRAME_SIZE> scratch{};
    const auto reconciled=reconcile(scratch,nullptr,snapshot);if(reconciled!=Status::Ok)return reconciled;
    std::array<uint64_t,sections> lengths{binding_bytes+(assessments?assessment_binding_bytes:0),parts_.historical.checkpoint_bytes(),parts_.retained.checkpoint_bytes(),parts_.owners.checkpoint_bytes(),0,0,0};
    if(parts_.graph.checkpoint_bytes(config_.graph_byte_limit,lengths[4])!=CausalDagEngine::CheckpointStatus::kOk||
       LocalAnalyticalCheckpoint::checkpoint_bytes(config_.analytical,parts_.windows,parts_.registers,lengths[5])!=LocalAnalyticalCheckpoint::Status::kOk||
       parts_.work.work_checkpoint_bytes(config_.work_byte_limit,lengths[6])!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk)return Status::ResourceLimit;
    uint64_t total=header_bytes;for(auto length:lengths)if(!add(total,length,config_.byte_limit))return Status::ResourceLimit;
    Digest analytical{};
    if(assessments&&analytical_digest(config_.analytical,parts_.windows,parts_.registers,snapshot,analytical)!=LocalAnalyticalCheckpoint::Status::kOk)return Status::ResourceLimit;
    struct Context{ReceiverCheckpoint* owner;RecoveryBinding binding;uint64_t snapshot,total;std::array<uint64_t,sections> lengths;std::optional<AssessmentBinding> assessments;};
    Context ctx{this,binding,snapshot,total,lengths,assessments?std::optional<AssessmentBinding>(*assessments):std::nullopt};
    const auto produce=[](void* raw,Write cb,void* target){
        auto& c=*static_cast<Context*>(raw);auto& self=*c.owner;auto& p=self.parts_;
        Slice header{cb,nullptr,target,header_bytes};Wire w{header,false};
        uint32_t format=c.assessments?2:1;
        if(!header_wire(w,c.total,c.snapshot,c.lengths,format)||header.remaining)return false;
        for(size_t i=0;i<sections;++i){Slice s{cb,nullptr,target,c.lengths[i]};bool ok=false;
            switch(i){
            case 0:{Wire b{s,false};ok=binding_wire(b,c.binding)&&(!c.assessments||assessment_binding_wire(b,*c.assessments));break;}
            case 1:ok=p.historical.write_checkpoint(Slice::put,&s)==HistoricalVerificationCatalog::Status::Ok;break;
            case 2:ok=p.retained.write_checkpoint(Slice::put,&s)==RetainedState::Status::kOk;break;
            case 3:ok=p.owners.write_checkpoint(Slice::put,&s)==ReceivingOwners::Status::kOk;break;
            case 4:ok=p.graph.write_checkpoint(Slice::put,&s,self.config_.graph_byte_limit)==CausalDagEngine::CheckpointStatus::kOk;break;
            case 5:ok=LocalAnalyticalCheckpoint::write_checkpoint(self.config_.analytical,p.windows,p.registers,c.snapshot,Slice::put,&s)==LocalAnalyticalCheckpoint::Status::kOk;break;
            case 6:ok=p.work.write_work_checkpoint(c.snapshot,Slice::put,&s,self.config_.work_byte_limit)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk;break;
            }
            if(!ok||s.remaining)return false;
        }return true;
    };
    const auto saved=storage.save(binding.checkpoint_generation,binding.journal_cut,total,produce,&ctx,protected_checkpoint,out);
    if(saved!=ReceivingCheckpoint::Status::kOk){out={};return Status::Unknown;}
    if(storage.validate(out)!=ReceivingCheckpoint::Status::kOk){out={};return Status::Corrupt;}
    verified_binding_=binding;
    verified_checkpoint_=out;
    verified_assessments_=ctx.assessments;live_assessments_=ctx.assessments;
    verified_analytical_digest_=analytical;verified_analytical_snapshot_=assessments?snapshot:0;
    return Status::Ok;
    }catch(const std::bad_alloc&){return Status::ResourceLimit;}catch(...){return Status::Unknown;}
}

ReceiverCheckpoint::Status ReceiverCheckpoint::save_with_assessments(ReceivingCheckpoint& storage,const RecoveryBinding& binding,
    uint64_t snapshot,const std::optional<ReceivingCheckpoint::Descriptor>& protected_checkpoint,
    AssessmentCompletionLog& log,const AssessmentPublication& publication,ReceivingCheckpoint& prefix_storage,
    const std::optional<ReceivingCheckpoint::Descriptor>& protected_prefix,ReceivingCheckpoint::Descriptor& out){
    out={};if(state_==RecoveryState::Restoring||state_==RecoveryState::Failed||state_==RecoveryState::Unknown)return Status::Busy;
    if(!coherent(config_)||!snapshot||binding.context!=config_.context)return Status::Invalid;
    if(!publication.matches_parts(config_.context,config_.analytical,parts_.windows,parts_.registers))return Status::Busy;
    if(log.status()!=AssessmentCompletionLog::Status::Ok||publication.context_digest()!=log.context_digest()||
       publication.last_published_sequence()!=log.last_completion_sequence()||publication.evaluation_boottime_ns()>snapshot)return Status::Inconsistent;
    if(parts_.work.outstanding_assessments()>log.stored_count())return Status::Busy;
    if(verified_assessments_&&(!protected_prefix||*protected_prefix!=verified_assessments_->prefix||
       !protected_checkpoint||*protected_checkpoint!=verified_checkpoint_))return Status::Invalid;
    try{
        struct Check{
            ReceiverCheckpoint* owner;
            uint64_t seen{};
            size_t historical_released{};
            Status status{Status::Ok};
            std::unique_ptr<uint8_t[]> scratch_buf{std::make_unique<uint8_t[]>(ProtoDecoder::MAX_FRAME_SIZE)};
        };
        Check checked{this};
        const auto visit=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt&){
            auto& c=*static_cast<Check*>(raw);
            struct Match{const AssessmentRecord::Identity* identity;size_t at{},found{RuntimeReceivingParticipant::kWorkSlots};bool duplicate{};const ObservationAssessmentWork* work{};};Match match{&value.identity};
            const auto find=[](void* opaque,const ObservationAssessmentWork& work)noexcept{
                auto& m=*static_cast<Match*>(opaque);
                if(matches_work(work,*m.identity)){if(m.work)m.duplicate=true;m.found=m.at;m.work=&work;}
                ++m.at;return true;
            };
            if(c.owner->parts_.work.visit_work(find,&match)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk||match.duplicate){
                c.status=Status::Inconsistent;return false;
            }
            if(match.work){
                if(match.found>=RuntimeReceivingParticipant::kWorkSlots||value.process_entity!=entity(match.work->identity)||
                   (c.seen&(uint64_t{1}<<match.found))){
                    c.status=Status::Inconsistent;return false;
                }
                c.seen|=uint64_t{1}<<match.found;
            }else{
                const auto owner_id=DurableReceivingParticipant::assessment_id(
                    c.owner->config_.context,value.identity.signer,value.identity.epoch,value.identity.sequence,value.identity.payload);
                ReceivingOwners::OwnerView view{};
                if(c.owner->parts_.owners.find_named(ReceivingOwners::OwnerKind::kAssessmentWork,owner_id,view)==ReceivingOwners::Status::kOk){
                    c.status=Status::Inconsistent;return false;
                }
                ObservationAssessmentWork historical_work{};
                std::span<uint8_t> scratch_span{c.scratch_buf.get(),ProtoDecoder::MAX_FRAME_SIZE};
                if(!reconstruct_historical_work(*c.owner,value,scratch_span,historical_work)||value.process_entity!=entity(historical_work.identity)){
                    c.status=Status::Corrupt;return false;
                }
                ++c.historical_released;
            }
            return true;
        };
        const auto status=log.visit_stored(visit,&checked);
        if(status!=AssessmentCompletionLog::Status::Ok)return checked.status!=Status::Ok?checked.status:
            status==AssessmentCompletionLog::Status::ResourceLimit?Status::ResourceLimit:Status::Unknown;
        const auto work=parts_.work.outstanding_assessments();
        if(work>RuntimeReceivingParticipant::kWorkSlots)return Status::Inconsistent;
        if(checked.seen!=(work?(uint64_t{1}<<work)-1:0))return Status::Busy;
        if((checked.historical_released+work)!=log.stored_count())return Status::Inconsistent;
        LocalV2Replay::Snapshot current{};
        if(replay_.inspect(current)!=LocalV2Replay::InspectionStatus::Ok)return Status::Unknown;
        if(current!=binding.replay||snapshot<current.validated_time_floor)return Status::BindingMismatch;
        AssessmentBinding complete{};complete.published_sequence=publication.last_published_sequence();
        complete.evaluation_time=publication.evaluation_boottime_ns();complete.result_count=log.stored_count();complete.context=log.context_digest();
        const auto saved=log.save_checkpoint(prefix_storage,binding.checkpoint_generation,snapshot,protected_prefix,complete.prefix);
        if(saved!=AssessmentCompletionLog::Status::Ok)return saved==AssessmentCompletionLog::Status::ResourceLimit?Status::ResourceLimit:
            saved==AssessmentCompletionLog::Status::Invalid?Status::Invalid:Status::Unknown;
        if(complete.prefix.generation!=binding.checkpoint_generation||complete.prefix.journal_cut!=binding.journal_cut)return Status::BindingMismatch;
        return save_impl(storage,binding,snapshot,protected_checkpoint,out,&complete);
    }catch(const std::bad_alloc&){return Status::ResourceLimit;}catch(...){return Status::Unknown;}
}
bool ReceiverCheckpoint::validates_assessment_checkpoint(const ReceivingCheckpoint& storage,const ReceivingCheckpoint& prefix,
    const ReceivingCheckpoint::Descriptor& selected)const{
    if((state_!=RecoveryState::Closed&&state_!=RecoveryState::Ready)||!verified_binding_||!verified_assessments_||
       selected!=verified_checkpoint_||verified_assessments_->prefix.generation!=selected.generation||
       verified_assessments_->prefix.journal_cut!=selected.journal_cut||storage.validate(selected)!=ReceivingCheckpoint::Status::kOk||
       prefix.validate(verified_assessments_->prefix)!=ReceivingCheckpoint::Status::kOk)return false;
    LocalV2Replay::Snapshot current{};return replay_.inspect(current)==LocalV2Replay::InspectionStatus::Ok&&current==verified_binding_->replay;
}

ReceiverCheckpoint::Status ReceiverCheckpoint::restore(ReceivingCheckpoint& storage,
    const ReceivingCheckpoint::Descriptor& selected,const RecoveryJournalAnchor& journal,
    uint64_t now,std::span<uint8_t> scratch){
    return restore_impl(storage,selected,journal,nullptr,now,scratch);
}
ReceiverCheckpoint::Status ReceiverCheckpoint::restore_with_admission_tail(ReceivingCheckpoint& storage,
    const ReceivingCheckpoint::Descriptor& selected,const ReceivingJournal& journal,
    uint64_t now,std::span<uint8_t> scratch){
    if(journal.status()!=ReceivingJournal::Status::kOk||journal.recovery_status()!=ReceivingJournal::Status::kOk||
       journal.format()!=ReceivingJournal::Format::kRecovery){state_=RecoveryState::Unknown;return Status::Unknown;}
    const RecoveryJournalAnchor anchor{journal.checkpoint_cut(),journal.next_sequence(),journal.checkpoint_digest()};
    return restore_impl(storage,selected,anchor,&journal,now,scratch);
}
struct ReceiverCheckpoint::AssessmentImport {
    ReceivingJournal& journal;
    const AssessmentRecord::Limits& limits;
    std::span<uint8_t> scratch;
    std::array<ReceiverCheckpoint::CompletedWorkItem,RuntimeReceivingParticipant::kWorkSlots> completed{};
    size_t count{};
    const ReceivingCheckpoint* prefix_storage{};
    AssessmentBinding live{};
    Digest analytical{};
    uint64_t snapshot{};
};
ReceiverCheckpoint::Status ReceiverCheckpoint::restore_with_assessment_tail(ReceivingCheckpoint& storage,
    const ReceivingCheckpoint::Descriptor& selected,ReceivingJournal& journal,uint64_t now,
    std::span<uint8_t> scratch,const AssessmentRecord::Limits& limits,std::span<uint8_t> result_scratch){
    if(journal.status()!=ReceivingJournal::Status::kOk||journal.recovery_status()!=ReceivingJournal::Status::kOk||
       journal.format()!=ReceivingJournal::Format::kRecovery){
        if(state_==RecoveryState::Closed)state_=RecoveryState::Unknown;
        return Status::Unknown;
    }
    AssessmentImport assessments{journal,limits,result_scratch};
    const RecoveryJournalAnchor anchor{journal.checkpoint_cut(),journal.next_sequence(),journal.checkpoint_digest()};
    return restore_impl(storage,selected,anchor,&journal,now,scratch,&assessments);
}
ReceiverCheckpoint::Status ReceiverCheckpoint::restore_with_assessment_tail(ReceivingCheckpoint& storage,
    const ReceivingCheckpoint::Descriptor& selected,ReceivingJournal& journal,uint64_t now,
    std::span<uint8_t> scratch,const AssessmentRecord::Limits& limits,std::span<uint8_t> result_scratch,
    const ReceivingCheckpoint& prefix_storage){
    if(journal.status()!=ReceivingJournal::Status::kOk||journal.recovery_status()!=ReceivingJournal::Status::kOk||
       journal.format()!=ReceivingJournal::Format::kRecovery){
        if(state_==RecoveryState::Closed)state_=RecoveryState::Unknown;
        return Status::Unknown;
    }
    AssessmentImport assessments{journal,limits,result_scratch};assessments.prefix_storage=&prefix_storage;
    const RecoveryJournalAnchor anchor{journal.checkpoint_cut(),journal.next_sequence(),journal.checkpoint_digest()};
    return restore_impl(storage,selected,anchor,&journal,now,scratch,&assessments);
}

ReceiverCheckpoint::Status ReceiverCheckpoint::assess_and_complete(ReceivingJournal& journal,
    AssessmentCompletionLog& log,AssessmentPublication& publication,const ObservationAssessmentWork& work,
    const AssessmentInput* original,BaselineB0Evaluator& b0,CounterfactualEvaluator& cf,CandidateIndependenceModel& independence,
    uint64_t now,AssessmentRecord::Value& out){
    if(state_!=RecoveryState::Ready||!assessments_restored_||!verified_binding_||!live_assessments_)return Status::Unknown;
    if(!log.binds(journal)||!publication.matches_parts(config_.context,config_.analytical,parts_.windows,parts_.registers))return Status::Invalid;
    const auto& live=*live_assessments_;
    if(log.status()!=AssessmentCompletionLog::Status::Ok||publication.last_published_sequence()!=live.published_sequence||
       publication.context_digest()!=live.context||log.last_completion_sequence()!=live.published_sequence||
       log.context_digest()!=live.context||log.stored_count()!=live.result_count)return Status::BindingMismatch;
    struct Member {const ObservationAssessmentWork* wanted;bool found{};} member{&work};
    const auto find=[](void* raw,const ObservationAssessmentWork& candidate)noexcept{
        auto& m=*static_cast<Member*>(raw);m.found=m.found||m.wanted==&candidate;return true;
    };
    if(parts_.work.visit_work(find,&member)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk||!member.found)return Status::Invalid;
    for(size_t n=0;n<completed_work_count_;++n)if(matches_work(work,completed_work_[n].identity))return Status::AlreadyCompleted;
    if(next_unfinished_assessment()!=&work)return Status::Invalid;
    if(!now||now<work.prepared_boottime_ns)return Status::Invalid;
    if(completed_work_count_==completed_work_.size()||restored_assessment_count_==std::numeric_limits<uint64_t>::max()||live.result_count==std::numeric_limits<uint64_t>::max())return Status::ResourceLimit;
    AssessmentRecord::Identity identity;AssessmentRecord::InputContext input;
    const auto inspected=log.inspect_input(work,identity,input);
    if(inspected!=AssessmentCompletionLog::Status::Ok)return inspected==AssessmentCompletionLog::Status::ResourceLimit?Status::ResourceLimit:
        inspected==AssessmentCompletionLog::Status::Invalid?Status::Invalid:Status::Unknown;
    if(identity.context!=config_.context||input.base_checkpoint.generation!=verified_checkpoint_.generation||
       input.base_checkpoint.journal_cut!=verified_checkpoint_.journal_cut||input.base_checkpoint.digest!=verified_checkpoint_.digest)return Status::BindingMismatch;
    const CausalDagEngine* graph=&parts_.graph;const auto* windows=&parts_.windows;
    if(original){const auto& i=original->identity_;const auto& source=original->input_;
        if(i.context!=identity.context||i.signer!=identity.signer||i.payload!=identity.payload||i.epoch!=identity.epoch||i.sequence!=identity.sequence||
           i.evaluation_boottime_ns!=identity.evaluation_boottime_ns||!same_ref(work.evidence,i.archive)||!same_revision(i.revision,identity.revision)||
           source.base_checkpoint.generation!=input.base_checkpoint.generation||source.base_checkpoint.journal_cut!=input.base_checkpoint.journal_cut||
           source.base_checkpoint.digest!=input.base_checkpoint.digest||source.graph_admission_cut!=input.graph_admission_cut||source.analytical_completion_cut!=input.analytical_completion_cut)return Status::Invalid;
        graph=&original->graph_;windows=&original->windows_;
    }else{
        ReceivingJournal::Entry last{};
        if(input.analytical_completion_cut!=publication.last_published_sequence()||journal.next_sequence()!=input.graph_admission_cut+1||
           journal.read(input.graph_admission_cut,last)!=ReceivingJournal::Status::kOk||last.kind!=ReceivingJournal::Kind::kAdmissionCommitted||
           last.payload_digest!=identity.payload||last.signer!=identity.signer||last.producer_epoch!=identity.epoch||last.producer_sequence!=identity.sequence)return Status::BindingMismatch;
    }
    AssessmentPublication::Reservation prepared{};
    const auto fail=[&](Status status){
        if(prepared.token)(void)publication.cancel(prepared);
        state_=status==Status::Unknown?RecoveryState::Unknown:RecoveryState::Failed;
        parts_.work.mark_unknown();replay_.mark_history_uncertain();return status;
    };
    try{
        AssessmentRecord::Value value;value.identity=identity;value.input=input;value.process_entity=entity(work.identity);
        value.context_incomplete=work.context_incomplete||graph->observation_history_status()==ObservationHistoryStatus::kIncomplete;
        const auto evaluated=std::visit([&](const auto& event)->Status{
            using Event=std::decay_t<decltype(event)>;
            const ProcessIdentity process{event.host_boot_uuid,event.cgroup_uuid,event.birth_time_ns,event.host_pid,event.mnt_ns_id};
            if(process!=work.identity||event.event_id.empty())return Status::Inconsistent;
            if constexpr(std::is_same_v<Event,ParsedLifecycle>){value.kind=AssessmentRecord::Kind::LifecycleState;return Status::Ok;}
            else {
                const auto target="cgroup:"+event.cgroup_uuid;const auto old=windows->find(target);
                std::vector<EvidenceItemView> window=old==windows->end()?std::vector<EvidenceItemView>{}:old->second;
                const auto cutoff=identity.evaluation_boottime_ns>5'000'000'000ULL?identity.evaluation_boottime_ns-5'000'000'000ULL:0;
                window.erase(std::remove_if(window.begin(),window.end(),[&](const auto& item){return item.occurred_at_ns<cutoff;}),window.end());
                for(const auto& item:window)if(item.evidence_id==event.event_id)return Status::Inconsistent;
                EvidenceItemView view;view.evidence_id=event.event_id;view.target_entity_id=target;view.causal_root_id=value.process_entity;
                view.source_sensor_id=event.host_boot_uuid;view.upstream_input_id="ebpf-lsm";view.host_identity=event.host_boot_uuid;
                view.administrative_domain_id="default-mesh";view.signing_key_id=work.verified_signer_key_id;view.occurred_at_ns=event.observed_time_ns;
                window.push_back(std::move(view));
                if(window.size()>LocalAnalyticalCheckpoint::kWindowItemLimit)window.erase(window.begin(),window.begin()+static_cast<std::ptrdiff_t>(window.size()-LocalAnalyticalCheckpoint::kWindowItemLimit));
                if constexpr(std::is_same_v<Event,ParsedProcessExec>){
                    const auto current=graph->get_current_exec(work.identity);const auto node=graph->get_node(value.process_entity);
                    if(!current||!node||current->immutable_revision_id!=std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX)+event.event_id)return Status::Inconsistent;
                    value.results=b0.evaluate_exec(*graph,*node,node->parent_node_id,event.event_id,identity.evaluation_boottime_ns,&cf,&window,&independence);
                }else if constexpr(std::is_same_v<Event,ParsedSocketConnect>){
                    value.results=b0.evaluate_socket_connect(*graph,event,event.event_id,identity.evaluation_boottime_ns,&cf,&window,&independence);
                }else value.results=b0.evaluate_file_open(*graph,event,event.event_id,identity.evaluation_boottime_ns,&cf,&window,&independence);
                value.kind=value.results.empty()?AssessmentRecord::Kind::NoRule:AssessmentRecord::Kind::RuleResults;return Status::Ok;
            }
        },work.observation);
        if(evaluated!=Status::Ok)return fail(evaluated);
        const auto staged=publication.prepare_impl(work,value,prepared,false,original!=nullptr);
        if(staged!=AssessmentPublication::Status::Ok)return fail(staged==AssessmentPublication::Status::ResourceLimit?Status::ResourceLimit:Status::Inconsistent);
        const auto* canonical=publication.prepared_value(prepared);if(!canonical)return fail(Status::Unknown);
        // Reserve the returned immutable result before starting journal commit.
        // Its move publication below cannot allocate or throw after commit.
        AssessmentRecord::Value result=*canonical;
        AssessmentCompletionLog::Receipt receipt{};const auto stored=log.store(result,now,receipt);
        if(stored!=AssessmentCompletionLog::Status::Ok)return fail(stored==AssessmentCompletionLog::Status::ResourceLimit?Status::ResourceLimit:Status::Unknown);
        if(publication.commit(prepared,log,receipt)!=AssessmentPublication::Status::Ok)return fail(Status::Unknown);
        prepared={};
        completed_work_[completed_work_count_++]={identity,receipt.commit_journal_sequence,receipt.record_digest};++restored_assessment_count_;
        live_assessments_->published_sequence=receipt.commit_journal_sequence;live_assessments_->evaluation_time=identity.evaluation_boottime_ns;
        live_assessments_->result_count=log.stored_count();live_assessments_->context=receipt.next_context_digest;
        // A previous snapshot/hash cannot attest these newer maps. Refresh only
        // at a verified quiescent checkpoint, not by whole-map hashing per event.
        verified_analytical_snapshot_=0;verified_analytical_digest_={};
        static_assert(std::is_nothrow_move_assignable_v<AssessmentRecord::Value>);
        out=std::move(result);return Status::Ok;
    }catch(const std::bad_alloc&){return fail(Status::ResourceLimit);}catch(...){return fail(Status::Unknown);}
}

const ObservationAssessmentWork* ReceiverCheckpoint::next_unfinished_assessment() const noexcept {
    if(state_!=RecoveryState::Ready||!assessments_restored_)return nullptr;
    struct Search{const ReceiverCheckpoint* owner;const ObservationAssessmentWork* next{};};Search search{this};
    const auto visit=[](void* raw,const ObservationAssessmentWork& work)noexcept{
        auto& s=*static_cast<Search*>(raw);const auto key=digest({reinterpret_cast<const uint8_t*>(work.verified_signer_key_id.data()),work.verified_signer_key_id.size()});
        for(size_t n=0;n<s.owner->completed_work_count_;++n){const auto& identity=s.owner->completed_work_[n].identity;
            if(identity.signer==key&&identity.epoch==work.producer_epoch&&identity.sequence==work.producer_sequence&&
               identity.evaluation_boottime_ns==work.prepared_boottime_ns&&same_ref(work.evidence,identity.archive)&&
               same_revision(work.revision,identity.revision))return true;
        }
        s.next=&work;return false;
    };
    (void)parts_.work.visit_work(visit,&search);return search.next;
}

ReceiverCheckpoint::Status ReceiverCheckpoint::release_completed_assessment_owner(
    ReceivingJournal& journal,const ObservationAssessmentWork& work,uint64_t now){
    if(state_!=RecoveryState::Ready||!assessments_restored_||!verified_binding_||!live_assessments_)return Status::Unknown;
    if(journal.status()!=ReceivingJournal::Status::kOk||journal.format()!=ReceivingJournal::Format::kRecovery)return Status::Unknown;
    if(!now||now<work.prepared_boottime_ns)return Status::Invalid;
    if(!parts_.work.count_||parts_.work.work_[parts_.work.head_].get()!=&work)return Status::Invalid;

    size_t work_idx=SIZE_MAX;
    for(size_t n=0;n<completed_work_count_;++n){
        if(matches_work(work,completed_work_[n].identity)){
            work_idx=n;break;
        }
    }
    if(work_idx==SIZE_MAX)return Status::Invalid;

    EvidenceArchive::RecordView archive_record{};
    EvidenceArchive::ArchiveRef ref{work.evidence.append_log_offset,work.evidence.archive_generation,work.evidence.length,work.evidence.digest};
    if(archive_.inspect(ref,archive_record)!=EvidenceArchive::Status::kOk||archive_record.pins==0)
        return Status::Inconsistent;

    const bool is_exec=std::holds_alternative<ParsedProcessExec>(work.observation);
    if(!is_exec){
        std::string event_id;
        std::visit([&](const auto& ev){event_id=ev.event_id;},work.observation);
        bool in_window=false;
        for(const auto& [target,items]:parts_.windows){
            for(const auto& item:items){
                if(item.evidence_id==event_id){in_window=true;break;}
            }
            if(in_window)break;
        }
        if(in_window){
            struct OtherCtx {
                const EvidenceArchive::ArchiveRef* ref;
                bool found{};
            } other_ctx{&ref};
            const auto check_other=[](void* ctx,const ReceivingOwners::OwnerView& ov)noexcept{
                auto& c=*static_cast<OtherCtx*>(ctx);
                if(same_ref(ov.claim.archive,*c.ref)){
                    if(ov.kind==ReceivingOwners::OwnerKind::kProposalProof||
                       ov.kind==ReceivingOwners::OwnerKind::kConflict||
                       ov.kind==ReceivingOwners::OwnerKind::kDependency){
                        c.found=true;return false;
                    }
                }
                return true;
            };
            (void)parts_.owners.visit_archive_owners(check_other,&other_ctx);
            if(!other_ctx.found)return Status::Invalid;
        }
    }

    const auto signer_key=digest({reinterpret_cast<const uint8_t*>(work.verified_signer_key_id.data()),work.verified_signer_key_id.size()});
    const auto payload_digest=completed_work_[work_idx].identity.payload;
    const auto owner_id=DurableReceivingParticipant::assessment_id(
        config_.context,signer_key,work.producer_epoch,work.producer_sequence,payload_digest);

    ReceivingOwners::OwnerView view{};
    if(parts_.owners.find_named(ReceivingOwners::OwnerKind::kAssessmentWork,owner_id,view)!=ReceivingOwners::Status::kOk)
        return Status::Inconsistent;

    uint64_t prev_seq=0;
    for(auto seq=journal.next_sequence()-1;seq>=journal.first_sequence();--seq){
        ReceivingJournal::Entry e{};
        if(journal.read(seq,e)==ReceivingJournal::Status::kOk&&same_ref(e.evidence,ref)){
            if(e.kind==ReceivingJournal::Kind::kOwnerPinsTransition||e.kind==ReceivingJournal::Kind::kOwnerAcquire){
                prev_seq=seq;break;
            }
        }
        if(seq==journal.first_sequence())break;
    }

    ReceivingOwners::Reservation owner_res{};
    const auto prep=parts_.owners.prepare_release(view.handle,[](void*,const ReceivingOwners::OwnerView&)noexcept{return true;},nullptr,owner_res);
    if(prep!=ReceivingOwners::Status::kOk)
        return prep==ReceivingOwners::Status::kPinned?Status::Invalid:Status::Inconsistent;

    ReceivingJournal::Reservation journal_res{};
    if(journal.reserve(1,journal_res)!=ReceivingJournal::Status::kOk){
        (void)parts_.owners.cancel(owner_res);return Status::ResourceLimit;
    }

    ReceivingJournal::Entry entry{};
    entry.kind=ReceivingJournal::Kind::kOwnerPinsTransition;
    entry.owner=ReceivingJournal::Owner::kAssessmentWork;
    entry.owner_id=owner_id;
    entry.transaction=journal.next_sequence();
    entry.evidence=ref;
    entry.revision=work.revision;
    entry.signer=signer_key;
    entry.producer_epoch=work.producer_epoch;
    entry.producer_sequence=work.producer_sequence;
    entry.observed_boottime_ns=archive_record.observed_boottime_ns;
    entry.payload_digest=payload_digest;
    entry.facts.configuration=config_.context.configuration;
    entry.facts.model=config_.context.model;
    entry.facts.prepared_boottime_ns=work.prepared_boottime_ns;

    HistoricalVerificationCatalog::View hist_view{};
    if(parts_.historical.find_signer(signer_key,hist_view)){
        entry.facts.public_key=hist_view.public_key;
        entry.facts.policy=hist_view.first_policy;
    }

    entry.pin_transition.operation=ReceivingJournal::Entry::PinTransition::Operation::kRelease;
    entry.pin_transition.expected_pins=archive_record.pins;
    entry.pin_transition.resulting_pins=archive_record.pins-1;
    entry.pin_transition.cause_sequence=completed_work_[work_idx].commit_journal_sequence;
    entry.pin_transition.cause_digest=completed_work_[work_idx].record_digest;
    entry.pin_transition.previous_sequence=prev_seq;
    entry.pin_transition.transition_boottime_ns=now;

    uint64_t committed_seq{};
    if(journal.append(journal_res,entry,committed_seq)!=ReceivingJournal::Status::kOk){
        (void)parts_.owners.cancel(owner_res);state_=RecoveryState::Unknown;return Status::Unknown;
    }

    const auto unknown=[&](){
        (void)parts_.owners.cancel(owner_res);
        state_=RecoveryState::Unknown;parts_.work.mark_unknown();replay_.mark_history_uncertain();
        return Status::Unknown;
    };
    if(archive_.unpin(ref)!=EvidenceArchive::Status::kOk)return unknown();
    if(parts_.owners.commit_release(owner_res)!=ReceivingOwners::Status::kOk)return unknown();
    if(const auto* exit=std::get_if<ParsedLifecycle>(&work.observation);exit&&exit->is_exit()){
        const auto retired=parts_.graph.retire_archived_exit(work.identity,exit->event_time_ns,
            &RuntimeReceivingParticipant::canonical_exit_history_retained,&parts_.work);
        if(retired==ProjectionRetirementStatus::kBusy||retired==ProjectionRetirementStatus::kInvalidCausality)
            return unknown();
    }
    if(parts_.work.retire_work_after_owner_release(&work,nullptr)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk)return unknown();

    for(size_t j=work_idx+1;j<completed_work_count_;++j){
        completed_work_[j-1]=completed_work_[j];
    }
    --completed_work_count_;
    return Status::Ok;
}

bool ReceiverCheckpoint::reconstruct_historical_work(const ReceiverCheckpoint& owner,
    const AssessmentRecord::Value& value,std::span<uint8_t> scratch,ObservationAssessmentWork& out){
    if(scratch.size()<ProtoDecoder::MAX_FRAME_SIZE)return false;
    HistoricalVerificationCatalog::View historical{};
    if(!owner.parts_.historical.find_signer(value.identity.signer,historical))return false;
    size_t length{};
    if(owner.archive_.read_into(value.identity.archive,scratch,length)!=EvidenceArchive::Status::kOk||
       length!=value.identity.archive.length)return false;
    const auto verified=owner.parts_.historical.verify_archived(scratch.first(length),historical.key_id);
    if(!verified||(*verified)->producer_epoch!=value.identity.epoch||
       (*verified)->producer_sequence!=value.identity.sequence||
       digest((*verified)->raw_payload)!=value.identity.payload||
       digest({reinterpret_cast<const uint8_t*>((*verified)->verified_signer_key_id.data()),(*verified)->verified_signer_key_id.size()})!=value.identity.signer)
        return false;
    out={};
    out.verified_signer_key_id=(*verified)->verified_signer_key_id;
    out.evidence.append_log_offset=value.identity.archive.absolute_offset;
    out.evidence.archive_generation=value.identity.archive.generation;
    out.evidence.length=value.identity.archive.length;
    out.evidence.reserved=0;
    out.evidence.producer_epoch=value.identity.epoch;
    out.evidence.sequence=value.identity.sequence;
    out.evidence.digest=value.identity.archive.digest;
    out.revision=value.identity.revision;
    out.producer_epoch=(*verified)->producer_epoch;
    out.producer_sequence=(*verified)->producer_sequence;
    out.prepared_boottime_ns=value.identity.evaluation_boottime_ns;
    out.context_incomplete=value.context_incomplete;
    if((*verified)->exec_payload)out.observation=*(*verified)->exec_payload;
    else if((*verified)->connect_payload)out.observation=*(*verified)->connect_payload;
    else if((*verified)->file_payload)out.observation=*(*verified)->file_payload;
    else if((*verified)->lifecycle_payload)out.observation=*(*verified)->lifecycle_payload;
    else return false;
    out.identity=std::visit([](const auto& event){
        return ProcessIdentity{event.host_boot_uuid,event.cgroup_uuid,
            event.birth_time_ns,event.host_pid,event.mnt_ns_id};
    },out.observation);
    return value.process_entity==entity(out.identity);
}

ReceiverCheckpoint::Status ReceiverCheckpoint::restore_impl(ReceivingCheckpoint& storage,
    const ReceivingCheckpoint::Descriptor& selected,const RecoveryJournalAnchor& journal,
    const ReceivingJournal* tail,uint64_t now,std::span<uint8_t> scratch,AssessmentImport* assessments){
    if(state_!=RecoveryState::Closed)return Status::Busy;
    if(!coherent(config_)){state_=RecoveryState::Failed;return Status::Invalid;}
    if(parts_.historical.size()||parts_.retained.live_lifetimes()||parts_.retained.live_revisions()||parts_.owners.live_owners()||
       parts_.graph.node_count()||!parts_.windows.empty()||!parts_.registers.empty()||parts_.work.outstanding_assessments())return Status::Invalid;
    state_=RecoveryState::Restoring;Status result=Status::Corrupt;
    RuntimeReceivingParticipant::RestoreReservation work{};
    ArchivePinPlan pin_plan;
    try{
    if(now==0||scratch.size()<ProtoDecoder::MAX_FRAME_SIZE||selected.payload_bytes>config_.byte_limit){state_=RecoveryState::Failed;return Status::ResourceLimit;}
    LocalV2Replay::Snapshot current{};
    if(replay_.inspect(current)!=LocalV2Replay::InspectionStatus::Ok){state_=RecoveryState::Unknown;return Status::Unknown;}
    if(current.validated_time_floor>now){state_=RecoveryState::Failed;return Status::BindingMismatch;}
    struct Context{ReceiverCheckpoint* owner;const ReceivingCheckpoint::Descriptor* selected;const RecoveryJournalAnchor* journal;
        const LocalV2Replay::Snapshot* current;uint64_t now;std::span<uint8_t> scratch;
        RuntimeReceivingParticipant::RestoreReservation* work;Status result{Status::Corrupt};bool incomplete{};RecoveryBinding binding{};const ReceivingJournal* tail{};bool tail_required{};
        AssessmentImport* participant{};std::optional<AssessmentBinding> assessments{};uint64_t snapshot{};};
    Context ctx{this,&selected,&journal,&current,now,scratch,&work};ctx.tail=tail;ctx.participant=assessments;
    const auto consume=[](void* raw,Read cb,void* target){
        auto& c=*static_cast<Context*>(raw);auto& self=*c.owner;auto& p=self.parts_;
        uint64_t total{},snapshot{};std::array<uint64_t,sections> lengths{};
        Slice header{nullptr,cb,target,header_bytes};Wire w{header,true};
        uint32_t format{};
        if(!header_wire(w,total,snapshot,lengths,format)||header.remaining||total!=c.selected->payload_bytes||snapshot==0||snapshot>c.now||
           lengths[0]!=binding_bytes+(format==2?assessment_binding_bytes:0)||lengths[4]>self.config_.graph_byte_limit||lengths[5]>self.config_.analytical.encoded_byte_limit||
           lengths[6]>self.config_.work_byte_limit)return false;
        uint64_t sized=header_bytes;for(auto length:lengths)if(!add(sized,length,self.config_.byte_limit))return false;
        if(sized!=total)return false;
        c.snapshot=snapshot;
        if(format==2&&(!c.participant||!c.participant->prefix_storage)){c.result=Status::Unknown;return false;}
        for(size_t i=0;i<sections;++i){Slice s{nullptr,cb,target,lengths[i]};bool ok=false;
            switch(i){
            case 0:{RecoveryBinding binding{};Wire b{s,true};if(!binding_wire(b,binding))return false;
                if(format==2){AssessmentBinding complete{};
                    if(!assessment_binding_wire(b,complete)||complete.prefix.generation!=c.selected->generation||
                       complete.prefix.journal_cut!=c.selected->journal_cut||!complete.prefix.payload_bytes||
                       complete.published_sequence>c.selected->journal_cut||complete.evaluation_time>snapshot||
                       (complete.result_count?(!complete.published_sequence||!complete.evaluation_time):
                           (complete.published_sequence||complete.evaluation_time)))return false;
                    c.assessments=complete;
                }
                if(s.remaining)return false;
                const auto checked=validate_recovery_binding(binding,self.config_.context,
                    {c.selected->generation,c.selected->journal_cut,c.selected->digest},*c.journal,*c.current);
                if(checked.code!=RecoveryValidationCode::Match){
                    if(checked.code==RecoveryValidationCode::JournalTailRequired&&c.tail)c.tail_required=true;
                    else {
                        c.result=checked.code==RecoveryValidationCode::Unknown?Status::Unknown:
                            checked.code==RecoveryValidationCode::JournalTailRequired?Status::JournalTailRequired:Status::BindingMismatch;
                        return false;
                    }
                }
                if(snapshot<binding.replay.validated_time_floor)return false;
                c.binding=binding;c.incomplete=checked.history_incomplete;ok=true;break;}
            case 1:ok=p.historical.restore_checkpoint(Slice::take,&s,lengths[i],c.now)==HistoricalVerificationCatalog::Status::Ok;break;
            case 2:ok=p.retained.restore_checkpoint(Slice::take,&s)==RetainedState::Status::kOk;break;
            case 3:ok=p.owners.restore_checkpoint(Slice::take,&s)==ReceivingOwners::Status::kOk;break;
            case 4:ok=p.graph.restore_checkpoint(Slice::take,&s,lengths[i],c.now)==CausalDagEngine::CheckpointStatus::kOk;break;
            case 5:ok=LocalAnalyticalCheckpoint::restore_checkpoint(self.config_.analytical,p.windows,p.registers,Slice::take,&s,lengths[i],c.now)==LocalAnalyticalCheckpoint::Status::kOk;break;
            case 6:{const auto verify=[](void* raw_catalog,std::span<const uint8_t> bytes,std::string_view expected,std::optional<VerifiedEvidence>& out){
                    out=static_cast<HistoricalVerificationCatalog*>(raw_catalog)->verify_archived(bytes,expected);return out.has_value();};
                ok=p.work.prepare_work_restore(Slice::take,&s,lengths[i],c.now,c.scratch,verify,&p.historical,*c.work)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk;break;}
            }
            if(!ok||s.remaining)return false;
        }
        if(c.tail_required){c.result=Status::Ok;return true;}
        c.result=self.reconcile(c.scratch,c.work,snapshot);return c.result==Status::Ok;
    };
    const auto loaded=storage.restore(selected,consume,&ctx);
    result=loaded==ReceivingCheckpoint::Status::kOk?ctx.result:(ctx.result==Status::Ok?Status::Corrupt:ctx.result);
    std::unique_ptr<AssessmentCompletionLog> completions;
    if(loaded==ReceivingCheckpoint::Status::kOk&&result==Status::Ok&&assessments){
        const CommittedCut cut(ctx.binding,selected,ctx.incomplete);
        if(ctx.assessments)completions=std::make_unique<AssessmentCompletionLog>(assessments->journal,cut,assessments->limits,
            assessments->scratch,*assessments->prefix_storage,ctx.assessments->prefix,ctx.snapshot);
        else completions=std::make_unique<AssessmentCompletionLog>(assessments->journal,cut,assessments->limits,assessments->scratch);
        const auto checked=completions->status();
        if(checked!=AssessmentCompletionLog::Status::Ok)result=checked==AssessmentCompletionLog::Status::ResourceLimit?Status::ResourceLimit:
            checked==AssessmentCompletionLog::Status::Unknown?Status::Unknown:Status::Corrupt;
    }
    if(loaded==ReceivingCheckpoint::Status::kOk&&result==Status::Ok&&ctx.tail_required){
        result=restore_admission_records(*tail,ctx.binding,current,work,now,scratch,pin_plan,completions.get());
        if(result==Status::Ok){
            result=reconcile(scratch,&work,now,&pin_plan);
        }
    }
    if(loaded==ReceivingCheckpoint::Status::kOk&&result==Status::Ok&&completions){
        const CommittedCut cut(ctx.binding,selected,ctx.incomplete);
        std::unique_ptr<AssessmentPublication> publication;
        if(ctx.assessments){
            struct Summary{const AssessmentBinding* expected;AssessmentCompletionLog* log;uint64_t cut,snapshot,count{},last{},evaluation{};Digest chain{};bool zero_proof{};Status status{Status::Ok};};
            Summary summary{&*ctx.assessments,completions.get(),selected.journal_cut,ctx.snapshot};
            const auto inspect=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt& receipt){
                auto& s=*static_cast<Summary*>(raw);
                if(receipt.commit_journal_sequence<=s.cut){
                    if(receipt.completed_boottime_ns>s.snapshot){s.status=Status::BindingMismatch;return false;}
                    ++s.count;s.last=receipt.commit_journal_sequence;s.evaluation=value.identity.evaluation_boottime_ns;s.chain=receipt.next_context_digest;
                }else if(!s.count&&!s.zero_proof)s.zero_proof=s.log->confirms(receipt,s.expected->context);
                return true;
            };
            const auto checked=completions->visit_stored(inspect,&summary);
            if(!summary.count&&!summary.zero_proof&&completions->last_completion_sequence()<=selected.journal_cut)
                summary.zero_proof=completions->context_digest()==ctx.assessments->context;
            if(checked!=AssessmentCompletionLog::Status::Ok)result=summary.status!=Status::Ok?summary.status:Status::Corrupt;
            else if(summary.count!=ctx.assessments->result_count||summary.last!=ctx.assessments->published_sequence||
                summary.evaluation!=ctx.assessments->evaluation_time||
                (summary.count?summary.chain!=ctx.assessments->context:!summary.zero_proof))result=Status::Inconsistent;
            else {
                Digest analytical{};
                if(analytical_digest(config_.analytical,parts_.windows,parts_.registers,ctx.snapshot,analytical)!=LocalAnalyticalCheckpoint::Status::kOk)result=Status::ResourceLimit;
                else {
                    const auto& m=*ctx.assessments;
                    const AssessmentCut resumed(selected,m.prefix,m.published_sequence,m.evaluation_time,m.result_count,m.context,ctx.snapshot,analytical);
                    publication=std::make_unique<AssessmentPublication>(config_.context,cut,resumed,config_.analytical,parts_.windows,parts_.registers);
                }
            }
        }else publication=std::make_unique<AssessmentPublication>(config_.context,cut,config_.analytical,parts_.windows,parts_.registers);
        if(result==Status::Ok&&(!publication||publication->status()!=AssessmentPublication::Status::Ok))result=Status::Inconsistent;
        if(result==Status::Ok){
            struct Publish{ReceiverCheckpoint* owner;RuntimeReceivingParticipant::RestoreReservation* work;
                AssessmentCompletionLog* log;AssessmentPublication* publication;AssessmentImport* imported;uint64_t now,prefix_cut;uint64_t historical_released{};Status status{Status::Ok};std::span<uint8_t> scratch;};
            Publish publish{this,&work,completions.get(),publication.get(),assessments,now,ctx.assessments?selected.journal_cut:0,0,Status::Ok,scratch};
            const auto apply=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt& receipt){
                auto& p=*static_cast<Publish*>(raw);
                if(receipt.completed_boottime_ns>p.now){p.status=Status::BindingMismatch;return false;}
                struct Find{const AssessmentRecord::Identity* identity;const ObservationAssessmentWork* work{};bool duplicate{};};Find find{&value.identity};
                const auto match=[](void* opaque,const ObservationAssessmentWork& candidate)noexcept{
                    auto& f=*static_cast<Find*>(opaque);
                    if(matches_work(candidate,*f.identity)){
                        if(f.work)f.duplicate=true;
                        f.work=&candidate;
                    }
                    return true;
                };
                if(p.owner->parts_.work.visit_work(match,&find,p.work)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk){p.status=Status::Inconsistent;return false;}
                const ObservationAssessmentWork* target_work=find.work;
                ObservationAssessmentWork historical_work{};
                if(!target_work){
                    const auto owner_id=DurableReceivingParticipant::assessment_id(p.owner->config_.context,value.identity.signer,value.identity.epoch,value.identity.sequence,value.identity.payload);
                    ReceivingOwners::OwnerView view{};
                    if(p.owner->parts_.owners.find_named(ReceivingOwners::OwnerKind::kAssessmentWork,owner_id,view)==ReceivingOwners::Status::kOk){
                        p.status=Status::Inconsistent;return false;
                    }
                    if(!reconstruct_historical_work(*p.owner,value,p.scratch,historical_work)){
                        p.status=Status::Corrupt;return false;
                    }
                    target_work=&historical_work;
                }
                if((find.work&&find.duplicate)||value.process_entity!=entity(target_work->identity)){p.status=Status::Inconsistent;return false;}
                if(receipt.commit_journal_sequence>p.prefix_cut){
                    AssessmentPublication::Reservation prepared{};
                    if(p.publication->prepare_stored(*target_work,value,*p.log,receipt,prepared)!=AssessmentPublication::Status::Ok){p.status=Status::Inconsistent;return false;}
                    if(p.publication->commit(prepared,*p.log,receipt)!=AssessmentPublication::Status::Ok){p.status=Status::Unknown;return false;}
                }
                if(!find.work){
                    ++p.historical_released;
                }else{
                    if(p.imported->count==p.imported->completed.size()){p.status=Status::Inconsistent;return false;}
                    p.imported->completed[p.imported->count++]={value.identity,receipt.commit_journal_sequence,receipt.record_digest};
                }
                return true;
            };
            const auto restored=completions->visit_stored(apply,&publish);
            if(restored!=AssessmentCompletionLog::Status::Ok)result=publish.status!=Status::Ok?publish.status:
                restored==AssessmentCompletionLog::Status::ResourceLimit?Status::ResourceLimit:Status::Corrupt;
            else if(publication->last_published_sequence()!=completions->last_completion_sequence()||
                    publication->context_digest()!=completions->context_digest()||(publish.historical_released+assessments->count)!=completions->stored_count())result=Status::Inconsistent;
            else {
                result=reconcile(scratch,&work,now,&pin_plan);
                if(result==Status::Ok){
                    assessments->live=ctx.assessments.value_or(AssessmentBinding{});
                    assessments->live.published_sequence=publication->last_published_sequence();
                    assessments->live.evaluation_time=publication->evaluation_boottime_ns();
                    assessments->live.result_count=completions->stored_count();assessments->live.context=publication->context_digest();
                    assessments->snapshot=now;
                    if(analytical_digest(config_.analytical,parts_.windows,parts_.registers,now,assessments->analytical)!=LocalAnalyticalCheckpoint::Status::kOk)result=Status::ResourceLimit;
                }
            }
        }
    }
    if(loaded==ReceivingCheckpoint::Status::kOk&&result==Status::Ok){
        LocalV2Replay::Snapshot unchanged{};
        if(replay_.inspect(unchanged)!=LocalV2Replay::InspectionStatus::Ok||unchanged!=current)result=Status::Unknown;
        else {
            // Every participant has validated against the predicted final pin
            // view. Apply only these exact proved effects before publication.
            for(const auto& change:pin_plan){
                EvidenceArchive::RecordView record{};
                if(archive_.inspect(change.reference,record)!=EvidenceArchive::Status::kOk||
                   (record.pins!=change.expected&&record.pins!=change.resulting)){
                    result=Status::Unknown;break;
                }
                if(record.pins==change.expected&&archive_.unpin(change.reference)!=EvidenceArchive::Status::kOk){
                    result=Status::Unknown;break;
                }
            }
            if(result==Status::Ok)result=reconcile(scratch,&work,now);
            if(result!=Status::Ok){
                if(work.token)(void)parts_.work.cancel_work_restore(work);
                state_=result==Status::Unknown?RecoveryState::Unknown:RecoveryState::Failed;
                return result;
            }
            if(parts_.work.commit_work_restore(work)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk){
                result=Status::Inconsistent;
            }else{
            verified_binding_=ctx.binding;
            verified_checkpoint_=selected;verified_assessments_=ctx.assessments;
            if(assessments){
                live_assessments_=assessments->live;verified_analytical_digest_=assessments->analytical;verified_analytical_snapshot_=assessments->snapshot;
                completed_work_=assessments->completed;completed_work_count_=assessments->count;
                restored_assessment_count_=completions->stored_count();assessments_restored_=true;
            }
            if(ctx.incomplete)parts_.work.mark_unknown();
            state_=RecoveryState::Ready;
            return Status::Ok;
            }
        }
    }
    }catch(const std::bad_alloc&){result=Status::ResourceLimit;}catch(...){result=Status::Unknown;}
    if(work.token)(void)parts_.work.cancel_work_restore(work);
    state_=result==Status::Unknown||result==Status::JournalTailRequired?RecoveryState::Unknown:RecoveryState::Failed;
    return result;
}

ReceiverCheckpoint::Status ReceiverCheckpoint::restore_graph_at_admission(
    const ReceivingCheckpoint& storage,const ReceivingJournal& journal,uint64_t admission,
    const ObservationAssessmentWork& owned,std::span<uint8_t> scratch,CausalDagEngine& out)const {
    if(state_!=RecoveryState::Ready||!verified_binding_)return Status::Unknown;
    if(scratch.size()<ProtoDecoder::MAX_FRAME_SIZE)return Status::ResourceLimit;
    struct Ownership {const ObservationAssessmentWork* wanted;bool found{};} ownership{&owned};
    const auto member=[](void* raw,const ObservationAssessmentWork& work)noexcept{
        auto& c=*static_cast<Ownership*>(raw);c.found=c.found||c.wanted==&work;return true;
    };
    if(parts_.work.visit_work(member,&ownership)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk||!ownership.found)return Status::Invalid;
    if(journal.status()!=ReceivingJournal::Status::kOk||journal.recovery_status()!=ReceivingJournal::Status::kOk||
       journal.format()!=ReceivingJournal::Format::kRecovery)return Status::Unknown;
    const auto end=journal.next_sequence();const auto& selected=verified_checkpoint_;
    if(admission<=selected.journal_cut||admission>=end||journal.checkpoint_cut()!=selected.journal_cut||
       journal.checkpoint_digest()!=selected.digest)return Status::BindingMismatch;
    LocalV2Replay::Snapshot before{};
    if(replay_.inspect(before)!=LocalV2Replay::InspectionStatus::Ok)return Status::Unknown;
    const auto checked=validate_recovery_binding(*verified_binding_,config_.context,
        {selected.generation,selected.journal_cut,selected.digest},{journal.checkpoint_cut(),end,journal.checkpoint_digest()},before);
    if(checked.code!=RecoveryValidationCode::Match&&checked.code!=RecoveryValidationCode::JournalTailRequired)return Status::BindingMismatch;
    try {
    auto candidate=std::make_unique<CausalDagEngine>();
    struct Context {const ReceiverCheckpoint* self;CausalDagEngine* graph;uint64_t time,admission;Status status{Status::Corrupt};} context{this,candidate.get(),owned.prepared_boottime_ns,admission};
    const auto consume=[](void* raw,Read callback,void* target){
        auto& c=*static_cast<Context*>(raw);const auto& self=*c.self;
        uint64_t total{},snapshot{};std::array<uint64_t,sections> lengths{};
        Slice header{nullptr,callback,target,header_bytes};Wire w{header,true};
        uint32_t format{};
        if(!header_wire(w,total,snapshot,lengths,format)||header.remaining||total!=self.verified_checkpoint_.payload_bytes||
           (self.verified_checkpoint_.journal_cut<c.admission&&snapshot>c.time)||lengths[0]!=binding_bytes+(format==2?assessment_binding_bytes:0)||
           lengths[4]>self.config_.graph_byte_limit)return false;
        uint64_t sum=header_bytes;for(const auto length:lengths)if(!add(sum,length,self.config_.byte_limit))return false;
        if(sum!=total)return false;
        for(size_t i=0;i<sections;++i){Slice slice{nullptr,callback,target,lengths[i]};
            if(i==0){RecoveryBinding binding{};Wire b{slice,true};const auto& saved=*self.verified_binding_;
                if(!binding_wire(b,binding)||binding.version!=saved.version||binding.context!=saved.context||
                   binding.checkpoint_generation!=saved.checkpoint_generation||binding.journal_cut!=saved.journal_cut||binding.replay!=saved.replay)return false;
                if(format==2){AssessmentBinding complete{};
                    if(!assessment_binding_wire(b,complete)||!self.verified_assessments_||complete!=*self.verified_assessments_)return false;
                }else if(self.verified_assessments_)return false;
            }else if(i==4){
                const auto imported=c.graph->restore_checkpoint(Slice::take,&slice,lengths[i],c.time);
                if(imported!=CausalDagEngine::CheckpointStatus::kOk){
                    c.status=imported==CausalDagEngine::CheckpointStatus::kResourceLimit?Status::ResourceLimit:Status::Inconsistent;return false;
                }
            }else{
                std::array<uint8_t,4096> skip{};
                while(slice.remaining)if(!Slice::take(&slice,std::span<uint8_t>(skip).first(static_cast<size_t>(std::min<uint64_t>(skip.size(),slice.remaining)))))return false;
            }
            if(slice.remaining)return false;
        }
        c.status=Status::Ok;return true;
    };
    if(storage.restore(selected,consume,&context)!=ReceivingCheckpoint::Status::kOk)
        return context.status==Status::Ok?Status::Corrupt:context.status;
    RuntimeReceivingParticipant builder(*candidate,archive_,parts_.retained);
    bool target_seen=false;
    for(auto sequence=journal.first_sequence();sequence<=admission&&sequence<end;++sequence){
        ReceivingJournal::Entry row{};if(journal.read(sequence,row)!=ReceivingJournal::Status::kOk)return Status::Corrupt;
        if(row.kind!=ReceivingJournal::Kind::kAdmissionCommitted)continue;
        if(row.facts.configuration!=config_.context.configuration||row.facts.model!=config_.context.model||
           row.facts.prepared_boottime_ns>owned.prepared_boottime_ns)return Status::Inconsistent;
        HistoricalVerificationCatalog::View key{};
        if(!parts_.historical.find_signer(row.signer,key)||key.public_key!=row.facts.public_key)return Status::Inconsistent;
        size_t bytes{};if(archive_.read_into(row.evidence,scratch,bytes)!=EvidenceArchive::Status::kOk||bytes!=row.evidence.length)return Status::Inconsistent;
        const auto verified=parts_.historical.verify_archived(scratch.first(bytes),key.key_id);
        if(!verified||(*verified)->producer_epoch!=row.producer_epoch||(*verified)->producer_sequence!=row.producer_sequence||
           digest((*verified)->raw_payload)!=row.payload_digest)return Status::Corrupt;
        if(sequence==admission){
            if(!same_ref(owned.evidence,row.evidence)||!same_revision(owned.revision,row.revision)||
               owned.verified_signer_key_id!=key.key_id||owned.producer_epoch!=row.producer_epoch||
               owned.producer_sequence!=row.producer_sequence||owned.prepared_boottime_ns!=row.facts.prepared_boottime_ns)return Status::Inconsistent;
            target_seen=true;
        }
        RetainedState::EvidenceRef reference{};reference.append_log_offset=row.evidence.absolute_offset;
        reference.archive_generation=row.evidence.generation;reference.length=row.evidence.length;reference.digest=row.evidence.digest;
        reference.producer_epoch=row.producer_epoch;reference.sequence=row.producer_sequence;
        AdmissionParticipant::Reservation reservation{};
        const auto prepared=builder.prepare_observation(*verified,reference,row.facts.prepared_boottime_ns,reservation);
        if(prepared!=AdmissionParticipant::Status::kOk)return prepared==AdmissionParticipant::Status::kResourceLimit?Status::ResourceLimit:Status::Inconsistent;
        const auto projected=candidate->commit_observation(builder.graph_reservation_);
        builder.graph_reservation_={};builder.cancel_exec(reservation);
        if(projected!=ExecProjectionStatus::kAdded&&projected!=ExecProjectionStatus::kUpdated)return Status::Inconsistent;
    }
    if(!target_seen)return Status::Inconsistent;
    const auto process=entity(owned.identity);
    const bool exact=std::visit([&](const auto& event){
        using Event=std::decay_t<decltype(event)>;
        if constexpr(std::is_same_v<Event,ParsedProcessExec>){
            const auto current=candidate->get_current_exec(owned.identity);
            return current&&current->immutable_revision_id==std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX)+event.event_id;
        }else{
            // Qualified v2 history is the exact signed archive, not the legacy
            // materialized modality vectors. The target journal row above
            // proves the exact event; check its canonical projection here.
            if(!candidate->has_node(process))return false;
            if constexpr(std::is_same_v<Event,ParsedLifecycle>){
                const auto node=candidate->get_node(process);
                if(event.is_exit())return node&&node->exit_time_ns==event.event_time_ns;
                if(event.is_cred())return node&&node->uid==event.new_uid;
                const ProcessIdentity child{event.child_host_boot_uuid,event.child_cgroup_uuid,event.child_birth_time_ns,event.child_host_pid,event.child_mnt_ns_id};
                const auto projected=candidate->get_node(entity(child));
                return event.is_fork()&&projected&&projected->parent_node_id==process;
            }else{
                std::string resource;
                if constexpr(std::is_same_v<Event,ParsedSocketConnect>){
                    if(event.is_zero_endpoint)return true;
                    resource=!event.unix_path.empty()?"endpoint:unix:"+event.unix_path:
                        !event.remote_ip.empty()?"endpoint:net:"+event.remote_ip+":"+std::to_string(event.remote_port):
                        "endpoint:family:"+std::to_string(event.family);
                }else{
                    resource=event.inode?"file:v1:"+std::to_string(event.device_id)+":"+std::to_string(event.inode):
                        !event.file_path.empty()?"file:path:"+event.file_path:"file:dev:"+std::to_string(event.device_id);
                }
                const auto& edges=candidate->get_edges();
                return candidate->has_node(resource)&&std::any_of(edges.begin(),edges.end(),[&](const auto& edge){
                    return edge.source==process&&edge.target==resource&&edge.edge_type==EdgeType::ServiceDependence;
                });
            }
        }
    },owned.observation);
    if(!exact)return Status::Inconsistent;
    LocalV2Replay::Snapshot after{};
    if(replay_.inspect(after)!=LocalV2Replay::InspectionStatus::Ok||before!=after||journal.next_sequence()!=end)return Status::Unknown;
    out=std::move(*candidate);return Status::Ok;
    }catch(const std::bad_alloc&){return Status::ResourceLimit;}catch(...){return Status::Unknown;}
}

ReceiverCheckpoint::Status ReceiverCheckpoint::restore_assessment_input(
    const ReceivingCheckpoint& storage,ReceivingJournal& journal,const ObservationAssessmentWork& owned,
    std::span<uint8_t> scratch,const AssessmentRecord::Limits& limits,std::span<uint8_t> result_scratch,
    std::unique_ptr<AssessmentInput>& out,const ReceivingCheckpoint* prefix_storage)const{
    if(state_!=RecoveryState::Ready||!assessments_restored_||!verified_binding_)return Status::Unknown;
    if(scratch.size()<ProtoDecoder::MAX_FRAME_SIZE)return Status::ResourceLimit;
    struct Owned {const ObservationAssessmentWork* wanted;bool found{};} membership{&owned};
    const auto member=[](void* raw,const ObservationAssessmentWork& work)noexcept{
        auto& c=*static_cast<Owned*>(raw);c.found=c.found||c.wanted==&work;return true;
    };
    if(parts_.work.visit_work(member,&membership)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk||!membership.found)return Status::Invalid;
    if(verified_assessments_&&!prefix_storage)return Status::Unknown;
    const auto selected=selected_cut(storage,journal);if(!selected)return Status::BindingMismatch;
    const auto end=journal.next_sequence();LocalV2Replay::Snapshot before{};
    if(replay_.inspect(before)!=LocalV2Replay::InspectionStatus::Ok)return Status::Unknown;
    const auto log_status=[](AssessmentCompletionLog::Status status){
        if(status==AssessmentCompletionLog::Status::Ok)return Status::Ok;
        if(status==AssessmentCompletionLog::Status::Invalid)return Status::Invalid;
        if(status==AssessmentCompletionLog::Status::ResourceLimit)return Status::ResourceLimit;
        return status==AssessmentCompletionLog::Status::Corrupt?Status::Corrupt:Status::Unknown;
    };
    try{
        AssessmentRecord::Identity identity;identity.context=config_.context;
        identity.signer=digest({reinterpret_cast<const uint8_t*>(owned.verified_signer_key_id.data()),owned.verified_signer_key_id.size()});
        identity.epoch=owned.producer_epoch;identity.sequence=owned.producer_sequence;identity.evaluation_boottime_ns=owned.prepared_boottime_ns;
        identity.archive={owned.evidence.append_log_offset,owned.evidence.archive_generation,owned.evidence.length,owned.evidence.digest};identity.revision=owned.revision;
        size_t bytes{};if(archive_.read_into(identity.archive,scratch,bytes)!=EvidenceArchive::Status::kOk||bytes!=identity.archive.length)return Status::Inconsistent;
        const auto verified=parts_.historical.verify_archived(scratch.first(bytes),owned.verified_signer_key_id);
        if(!verified||(*verified)->producer_epoch!=identity.epoch||(*verified)->producer_sequence!=identity.sequence)return Status::Corrupt;
        identity.payload=digest((*verified)->raw_payload);
        auto candidate=std::unique_ptr<AssessmentInput>(new AssessmentInput(identity,{}));
        struct Context {const ReceiverCheckpoint* owner;AssessmentInput* candidate;uint64_t snapshot{};Status status{Status::Corrupt};} ctx{this,candidate.get()};
        const auto consume=[](void* raw,Read callback,void* target){
            auto& c=*static_cast<Context*>(raw);const auto& self=*c.owner;
            uint64_t total{},snapshot{};std::array<uint64_t,sections> lengths{};uint32_t format{};
            Slice header{nullptr,callback,target,header_bytes};Wire wire{header,true};
            if(!header_wire(wire,total,snapshot,lengths,format)||header.remaining||total!=self.verified_checkpoint_.payload_bytes||
               !snapshot||lengths[0]!=binding_bytes+(format==2?assessment_binding_bytes:0)||lengths[5]>self.config_.analytical.encoded_byte_limit)return false;
            if(snapshot>c.candidate->identity_.evaluation_boottime_ns){c.status=Status::BindingMismatch;return false;}
            uint64_t sum=header_bytes;for(const auto length:lengths)if(!add(sum,length,self.config_.byte_limit))return false;
            if(sum!=total)return false;
            c.snapshot=snapshot;
            for(size_t i=0;i<sections;++i){Slice slice{nullptr,callback,target,lengths[i]};
                if(i==0){RecoveryBinding binding{};Wire b{slice,true};const auto& expected=*self.verified_binding_;
                    if(!binding_wire(b,binding)||binding.version!=expected.version||binding.context!=expected.context||
                       binding.checkpoint_generation!=expected.checkpoint_generation||binding.journal_cut!=expected.journal_cut||binding.replay!=expected.replay)return false;
                    if(format==2){AssessmentBinding complete{};
                        if(!assessment_binding_wire(b,complete)||!self.verified_assessments_||complete!=*self.verified_assessments_)return false;
                    }else if(self.verified_assessments_)return false;
                }else if(i==5){
                    const auto restored=LocalAnalyticalCheckpoint::restore_checkpoint(self.config_.analytical,c.candidate->windows_,c.candidate->registers_,
                        Slice::take,&slice,lengths[i],c.candidate->identity_.evaluation_boottime_ns);
                    if(restored!=LocalAnalyticalCheckpoint::Status::kOk){
                        c.status=restored==LocalAnalyticalCheckpoint::Status::kResourceLimit||restored==LocalAnalyticalCheckpoint::Status::kAllocationFailure?Status::ResourceLimit:Status::Corrupt;return false;
                    }
                }else{
                    std::array<uint8_t,4096> skip{};
                    while(slice.remaining)if(!Slice::take(&slice,std::span<uint8_t>(skip).first(static_cast<size_t>(std::min<uint64_t>(skip.size(),slice.remaining)))))return false;
                }
                if(slice.remaining)return false;
            }
            c.status=Status::Ok;return true;
        };
        if(storage.restore(selected->checkpoint(),consume,&ctx)!=ReceivingCheckpoint::Status::kOk)return ctx.status==Status::Ok?Status::Corrupt:ctx.status;
        std::unique_ptr<AssessmentCompletionLog> log;
        if(verified_assessments_)log=std::make_unique<AssessmentCompletionLog>(journal,*selected,limits,result_scratch,*prefix_storage,verified_assessments_->prefix,ctx.snapshot);
        else log=std::make_unique<AssessmentCompletionLog>(journal,*selected,limits,result_scratch);
        if(log->status()!=AssessmentCompletionLog::Status::Ok)return log_status(log->status());
        const auto inspected=log->inspect_input(identity,candidate->input_);
        if(inspected!=AssessmentCompletionLog::Status::Ok)return log_status(inspected);
        const auto graph=restore_graph_at_admission(storage,journal,candidate->input_.graph_admission_cut,owned,scratch,candidate->graph_);
        if(graph!=Status::Ok)return graph;
        std::unique_ptr<AssessmentPublication> publication;
        if(verified_assessments_){const auto& m=*verified_assessments_;Digest analytical{};
            if(analytical_digest(config_.analytical,candidate->windows_,candidate->registers_,ctx.snapshot,analytical)!=LocalAnalyticalCheckpoint::Status::kOk)return Status::ResourceLimit;
            const AssessmentCut resumed(selected->checkpoint(),m.prefix,m.published_sequence,m.evaluation_time,m.result_count,m.context,ctx.snapshot,analytical);
            publication=std::make_unique<AssessmentPublication>(config_.context,*selected,resumed,config_.analytical,candidate->windows_,candidate->registers_);
        }else publication=std::make_unique<AssessmentPublication>(config_.context,*selected,config_.analytical,candidate->windows_,candidate->registers_);
        if(publication->status()!=AssessmentPublication::Status::Ok)return Status::Inconsistent;
        struct Apply {const ReceiverCheckpoint* owner;AssessmentCompletionLog* log;AssessmentPublication* publication;uint64_t base,admission,time;Status status{Status::Ok};std::span<uint8_t> scratch;};
        Apply apply{this,log.get(),publication.get(),selected->checkpoint().journal_cut,candidate->input_.graph_admission_cut,identity.evaluation_boottime_ns,Status::Ok,scratch};
        const auto restore=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt& receipt){
            auto& a=*static_cast<Apply*>(raw);
            if(receipt.commit_journal_sequence<=a.base||receipt.commit_journal_sequence>=a.admission)return true;
            if(receipt.completed_boottime_ns>a.time){a.status=Status::BindingMismatch;return false;}
            struct Find {const AssessmentRecord::Identity* identity;const ObservationAssessmentWork* work{};bool duplicate{};} find{&value.identity};
            const auto match=[](void* opaque,const ObservationAssessmentWork& work)noexcept{
                auto& f=*static_cast<Find*>(opaque);
                if(matches_work(work,*f.identity)){if(f.work)f.duplicate=true;f.work=&work;}return true;
            };
            if(a.owner->parts_.work.visit_work(match,&find)!=RuntimeReceivingParticipant::WorkCheckpointStatus::kOk||find.duplicate){a.status=Status::Inconsistent;return false;}
            const ObservationAssessmentWork* target_work=find.work;
            ObservationAssessmentWork historical_work{};
            if(!target_work){
                if(!reconstruct_historical_work(*a.owner,value,a.scratch,historical_work)){a.status=Status::Corrupt;return false;}
                target_work=&historical_work;
            }
            AssessmentPublication::Reservation reservation{};
            const auto prepared=a.publication->prepare_stored(*target_work,value,*a.log,receipt,reservation);
            if(prepared!=AssessmentPublication::Status::Ok){a.status=prepared==AssessmentPublication::Status::ResourceLimit?Status::ResourceLimit:Status::Inconsistent;return false;}
            if(a.publication->commit(reservation,*a.log,receipt)!=AssessmentPublication::Status::Ok){a.status=Status::Unknown;return false;}
            return true;
        };
        const auto restored=log->visit_stored(restore,&apply);
        if(restored!=AssessmentCompletionLog::Status::Ok)return apply.status!=Status::Ok?apply.status:log_status(restored);
        if(publication->last_published_sequence()!=candidate->input_.analytical_completion_cut)return Status::Inconsistent;
        LocalV2Replay::Snapshot after{};
        if(replay_.inspect(after)!=LocalV2Replay::InspectionStatus::Ok||before!=after||journal.next_sequence()!=end)return Status::Unknown;
        out.swap(candidate);return Status::Ok;
    }catch(const std::bad_alloc&){return Status::ResourceLimit;}catch(...){return Status::Unknown;}
}

std::optional<ReceiverCheckpoint::CommittedCut> ReceiverCheckpoint::selected_cut(
    const ReceivingCheckpoint& storage,const ReceivingJournal& journal)const {
    try {
    if((state_!=RecoveryState::Closed&&state_!=RecoveryState::Ready)||!verified_binding_||
       journal.status()!=ReceivingJournal::Status::kOk||journal.recovery_status()!=ReceivingJournal::Status::kOk||
       journal.format()!=ReceivingJournal::Format::kRecovery||
       storage.validate(verified_checkpoint_)!=ReceivingCheckpoint::Status::kOk)return std::nullopt;
    LocalV2Replay::Snapshot current{};
    if(replay_.inspect(current)!=LocalV2Replay::InspectionStatus::Ok)return std::nullopt;
    const auto checked=validate_recovery_binding(*verified_binding_,config_.context,
        {verified_checkpoint_.generation,verified_checkpoint_.journal_cut,verified_checkpoint_.digest},
        {journal.checkpoint_cut(),journal.next_sequence(),journal.checkpoint_digest()},current);
    if(checked.code!=RecoveryValidationCode::Match&&checked.code!=RecoveryValidationCode::JournalTailRequired)
        return std::nullopt;
    return CommittedCut(*verified_binding_,verified_checkpoint_,checked.history_incomplete);
    }catch(...){return std::nullopt;}
}
std::optional<ReceiverCheckpoint::AssessmentCut> ReceiverCheckpoint::assessment_cut(const ReceivingCheckpoint& storage,
    const ReceivingCheckpoint& prefix,const ReceivingJournal& journal)const{
    try{
        if(!live_assessments_||!verified_analytical_snapshot_||!selected_cut(storage,journal))return std::nullopt;
        if(verified_assessments_&&prefix.validate(verified_assessments_->prefix)!=ReceivingCheckpoint::Status::kOk)return std::nullopt;
        const auto& m=*live_assessments_;
        return AssessmentCut(verified_checkpoint_,m.prefix,m.published_sequence,m.evaluation_time,m.result_count,m.context,
            verified_analytical_snapshot_,verified_analytical_digest_);
    }catch(...){return std::nullopt;}
}

} // namespace kargus::assess
