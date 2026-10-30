#include "kargus/assess/assessment_publication.hpp"
#include "kargus/assess/observation_claim.hpp"
#include "blake3.h"
#include <atomic>
#include <algorithm>
#include <limits>
#include <type_traits>

namespace kargus::assess {
namespace {
using Publication=AssessmentPublication;using Status=Publication::Status;
using Windows=LocalAnalyticalCheckpoint::WindowMap;using Registers=LocalAnalyticalCheckpoint::RegisterMap;
using Digest=AssessmentRecord::Digest;
std::atomic<uint64_t> instance_counter{1};
uint64_t instance(){
    auto n=instance_counter.load(std::memory_order_relaxed);
    while(n&&n!=std::numeric_limits<uint64_t>::max()){
        if(instance_counter.compare_exchange_weak(n,n+1,std::memory_order_relaxed))return n;
    }return 0;
}
Digest signer(std::string_view key){Digest d{};blake3_hasher h;blake3_hasher_init(&h);blake3_hasher_update(&h,key.data(),key.size());blake3_hasher_finalize(&h,d.data(),d.size());return d;}
std::string entity(const ProcessIdentity& i){return "proc:v1:"+i.host_boot_uuid+":"+i.cgroup_uuid+":"+
    std::to_string(i.birth_boottime_ns)+":"+std::to_string(i.host_pid)+":"+std::to_string(i.mount_namespace_id);}
bool same_boot(const std::array<char,36>& boot,const std::array<uint8_t,16>& bytes){
    static constexpr char hex[]="0123456789abcdef";size_t position{};
    for(size_t i=0;i<bytes.size();++i){
        if(position==8||position==13||position==18||position==23){if(boot[position++]!='-')return false;}
        if(boot[position++]!=hex[bytes[i]>>4]||boot[position++]!=hex[bytes[i]&15])return false;
    }return position==boot.size();
}
bool same_ref(const RetainedState::EvidenceRef& a,const AssessmentRecord::Identity& b){
    return a.append_log_offset==b.archive.absolute_offset&&a.archive_generation==b.archive.generation&&a.length==b.archive.length&&
        a.digest==b.archive.digest&&a.producer_epoch==b.epoch&&a.sequence==b.sequence;
}
bool same_revision(RetainedState::RevisionRef a,RetainedState::RevisionRef b){return a.slot==b.slot&&a.reserved==b.reserved&&a.generation==b.generation;}
} // namespace
struct AssessmentPublication::Impl {
    RecoveryContext context;ReceivingCheckpoint::Descriptor base;LocalAnalyticalCheckpoint::Config config;
    Windows& windows;Registers& registers;Digest chain{};uint64_t published{},time{},instance_id{instance()},next_token{1};
    Status state{Status::Unknown};
    struct Pending {
        Reservation reservation;AssessmentRecord::Value value;Digest digest{};
        std::string target;uint64_t cutoff{};bool lifecycle{};
        Windows::node_type window;Registers::node_type reg;
    };
    std::unique_ptr<Pending> pending;
    Impl(const RecoveryContext& c,const ReceiverCheckpoint::CommittedCut& selected,const LocalAnalyticalCheckpoint::Config& bounds,
        Windows& w,Registers& r,const ReceiverCheckpoint::AssessmentCut* restored=nullptr):context(c),base(selected.checkpoint()),config(bounds),windows(w),registers(r){
        chain=AssessmentCompletionLog::genesis_context_digest(selected);
        if(restored){
            if(!instance_id||context!=selected.binding().context||restored->checkpoint()!=base||
               !same_boot(context.boot,config.boot_id)||!restored->snapshot_boottime_ns()||
               restored->evaluation_boottime_ns()>restored->snapshot_boottime_ns()||
               !config.window_target_capacity||!config.register_capacity||!config.encoded_byte_limit)return;
            blake3_hasher hash;blake3_hasher_init(&hash);
            const auto collect=[](void* raw,std::span<const uint8_t> bytes){
                blake3_hasher_update(static_cast<blake3_hasher*>(raw),bytes.data(),bytes.size());return true;
            };
            if(LocalAnalyticalCheckpoint::write_checkpoint(config,windows,registers,restored->snapshot_boottime_ns(),collect,&hash)!=LocalAnalyticalCheckpoint::Status::kOk)return;
            Digest bytes{};blake3_hasher_finalize(&hash,bytes.data(),bytes.size());
            if(bytes!=restored->analytical_digest())return;
            chain=restored->context_digest();published=restored->published_sequence();time=restored->evaluation_boottime_ns();
            state=Status::Ok;return;
        }
        if(instance_id&&context==selected.binding().context&&base.journal_cut==0&&selected.binding().replay.used_domains==0&&
           same_boot(context.boot,config.boot_id)&&windows.empty()&&registers.empty()&&config.window_target_capacity&&config.register_capacity&&config.encoded_byte_limit)
            state=Status::Ok;
    }
    bool matches(Reservation r)const noexcept{return pending&&r.token&&r.instance==instance_id&&r.token==pending->reservation.token;}
};
AssessmentPublication::AssessmentPublication(const RecoveryContext& context,const ReceiverCheckpoint::CommittedCut& selected,
    const LocalAnalyticalCheckpoint::Config& bounds,Windows& windows,Registers& registers)
    :impl_(std::make_unique<Impl>(context,selected,bounds,windows,registers)){}
AssessmentPublication::AssessmentPublication(const RecoveryContext& context,const ReceiverCheckpoint::CommittedCut& selected,
    const ReceiverCheckpoint::AssessmentCut& restored,const LocalAnalyticalCheckpoint::Config& bounds,Windows& windows,Registers& registers)
    :impl_(std::make_unique<Impl>(context,selected,bounds,windows,registers,&restored)){}
AssessmentPublication::~AssessmentPublication()=default;
AssessmentPublication::Status AssessmentPublication::status()const noexcept{return impl_->state;}
uint64_t AssessmentPublication::last_published_sequence()const noexcept{return impl_->published;}
AssessmentRecord::Digest AssessmentPublication::context_digest()const noexcept{return impl_->chain;}
uint64_t AssessmentPublication::evaluation_boottime_ns()const noexcept{return impl_->time;}
bool AssessmentPublication::matches_parts(const RecoveryContext& context,const LocalAnalyticalCheckpoint::Config& bounds,
    const Windows& windows,const Registers& registers)const noexcept{
    const auto& s=*impl_;return s.state==Status::Ok&&!s.pending&&s.context==context&& &s.windows==&windows&& &s.registers==&registers&&
        s.config.boot_id==bounds.boot_id&&s.config.encoded_byte_limit==bounds.encoded_byte_limit&&
        s.config.window_target_capacity==bounds.window_target_capacity&&s.config.register_capacity==bounds.register_capacity;
}
const AssessmentRecord::Value* AssessmentPublication::prepared_value(Reservation reservation)const noexcept {
    return impl_->matches(reservation)?&impl_->pending->value:nullptr;
}
bool AssessmentPublication::cancel(Reservation reservation)noexcept {
    if(!impl_->matches(reservation))return false;
    impl_->pending.reset();return true;
}
AssessmentPublication::Status AssessmentPublication::prepare(const ObservationAssessmentWork& work,
    const AssessmentRecord::Value& value,Reservation& out){
    return prepare_impl(work,value,out,false);
}
AssessmentPublication::Status AssessmentPublication::prepare_stored(const ObservationAssessmentWork& work,
    const AssessmentRecord::Value& value,const AssessmentCompletionLog& log,
    const AssessmentCompletionLog::Receipt& receipt,Reservation& out){
    out={};if(impl_->state!=Status::Ok)return impl_->state;
    if(!log.confirms(receipt,impl_->chain))return Status::Invalid;
    const auto discard=[](void*,std::span<const uint8_t>){return true;};
    AssessmentRecord::Limits limits{impl_->config.encoded_byte_limit,std::numeric_limits<uint32_t>::max(),
        std::numeric_limits<uint32_t>::max(),std::numeric_limits<uint32_t>::max()};
    Digest digest{};
    if(AssessmentRecord::write(value,limits,discard,nullptr,digest)!=AssessmentRecord::Status::Ok||
       digest!=receipt.record_digest)return Status::Invalid;
    const auto prepared=prepare_impl(work,value,out,true);
    if(prepared!=Status::Ok)return prepared;
    if(impl_->pending->digest!=receipt.record_digest||AssessmentRecord::assessment_id(value.identity)!=receipt.assessment_id||
       receipt.epoch!=value.identity.epoch||receipt.sequence!=value.identity.sequence){
        (void)cancel(out);out={};return Status::Invalid;
    }
    return Status::Ok;
}
AssessmentPublication::Status AssessmentPublication::prepare_impl(const ObservationAssessmentWork& work,
    const AssessmentRecord::Value& value,Reservation& out,bool stored,bool original_input){
    auto& s=*impl_;out={};if(s.state!=Status::Ok)return s.state;
    if(s.pending)return Status::ResourceLimit;
    const auto& i=value.identity;const auto& base=value.input.base_checkpoint;
    if(i.context!=s.context||i.epoch!=work.producer_epoch||i.sequence!=work.producer_sequence||
       i.evaluation_boottime_ns!=work.prepared_boottime_ns||i.evaluation_boottime_ns<s.time||
       i.signer!=signer(work.verified_signer_key_id)||!same_ref(work.evidence,i)||!same_revision(work.revision,i.revision)||
       value.process_entity!=entity(work.identity)||base.generation!=s.base.generation||base.journal_cut!=s.base.journal_cut||base.digest!=s.base.digest)
        return Status::Invalid;
    // The stored path has already proven exact immutable bytes and the next
    // publication predecessor through the independently validated log. Its
    // original admission input may predate earlier FIFO result publication.
    // Fresh callers still need the exact current analytical preimage. Only the
    // receiver's private completion operation may prove an original input for
    // recomputation; that path retains present uncertainty strengthening.
    if(!stored&&!original_input&&value.input.analytical_completion_cut!=s.published)return Status::Conflict;
    if(!s.next_token||s.next_token==std::numeric_limits<uint64_t>::max())return Status::ResourceLimit;
    try {
        auto p=std::make_unique<Impl::Pending>();p->value=value;p->value.context_incomplete=value.context_incomplete||(!stored&&work.context_incomplete);
        p->cutoff=i.evaluation_boottime_ns>5'000'000'000ULL?i.evaluation_boottime_ns-5'000'000'000ULL:0;
        const auto prepared=std::visit([&](const auto& event)->Status{
            using Event=std::decay_t<decltype(event)>;
            const ProcessIdentity identity{event.host_boot_uuid,event.cgroup_uuid,event.birth_time_ns,event.host_pid,event.mnt_ns_id};
            if(identity!=work.identity||event.event_id.empty()||event.host_boot_uuid!=std::string_view(s.context.boot.data(),s.context.boot.size()))return Status::Invalid;
            if constexpr(std::is_same_v<Event,ParsedLifecycle>){
                if(value.kind!=AssessmentRecord::Kind::LifecycleState||!value.results.empty())return Status::Invalid;
                p->lifecycle=true;return Status::Ok;
            }else{
                if(value.kind==AssessmentRecord::Kind::LifecycleState)return Status::Invalid;
                p->target="cgroup:"+event.cgroup_uuid;
                const auto old_window=s.windows.find(p->target);const auto old_reg=s.registers.find(value.process_entity);
                // Preserve the existing target/register capacity semantics;
                // capacity exhaustion never evicts unresolved state.
                if((old_window==s.windows.end()&&s.windows.size()>=s.config.window_target_capacity)||
                   (old_reg==s.registers.end()&&s.registers.size()>=s.config.register_capacity))return Status::ResourceLimit;
                std::vector<EvidenceItemView> window=old_window==s.windows.end()?std::vector<EvidenceItemView>{}:old_window->second;
                window.erase(std::remove_if(window.begin(),window.end(),[&](const auto& item){return item.occurred_at_ns<p->cutoff;}),window.end());
                for(const auto& item:window)if(item.evidence_id==event.event_id)return Status::Conflict;
                EvidenceItemView view;view.evidence_id=event.event_id;view.target_entity_id=p->target;view.causal_root_id=value.process_entity;
                view.source_sensor_id=event.host_boot_uuid;view.upstream_input_id="ebpf-lsm";view.host_identity=event.host_boot_uuid;
                view.administrative_domain_id="default-mesh";view.signing_key_id=work.verified_signer_key_id;view.occurred_at_ns=event.observed_time_ns;
                window.push_back(std::move(view));
                if(window.size()>LocalAnalyticalCheckpoint::kWindowItemLimit)
                    window.erase(window.begin(),window.begin()+static_cast<std::ptrdiff_t>(window.size()-LocalAnalyticalCheckpoint::kWindowItemLimit));
                EpistemicMultiValueRegister reg=old_reg==s.registers.end()?EpistemicMultiValueRegister{}:old_reg->second;
                if(!p->value.results.empty()){
                    const auto replica=LocalV2Replay::producer_replica_id(event.host_boot_uuid,work.verified_signer_key_id,work.producer_epoch);
                    if(!replica)return Status::Invalid;
                    const auto claim=record_observation_risk(reg,value.process_entity,p->value.results,i.evaluation_boottime_ns,*replica,work.producer_sequence);
                    if(claim!=ObservationClaimStatus::Recorded)return claim==ObservationClaimStatus::Conflict?Status::Conflict:Status::Invalid;
                    if(p->value.context_incomplete||reg.is_shield_triggered()||reg.status()==EpistemicStatus::DEGRADED_UNRESOLVED){
                        p->value.context_incomplete=true;
                        for(auto& result:p->value.results){
                            // Historical output is immutable. A contradictory
                            // restored preimage must refuse, not rewrite it.
                            if(stored&&!result.require_human_override)return Status::Conflict;
                            if(!stored)result.require_human_override=true;
                        }
                    }
                }
                Windows window_node;window_node.emplace(p->target,std::move(window));p->window=window_node.extract(p->target);
                Registers register_node;register_node.emplace(value.process_entity,std::move(reg));p->reg=register_node.extract(value.process_entity);
                if(old_window==s.windows.end())s.windows.reserve(s.windows.size()+1);
                if(old_reg==s.registers.end())s.registers.reserve(s.registers.size()+1);
                return Status::Ok;
            }
        },work.observation);
        if(prepared!=Status::Ok)return prepared;
        const auto hash_bytes=[](void* raw,std::span<const uint8_t>){(void)raw;return true;};
        // Result-size ceiling is the existing analytical encoded ceiling; the
        // result log separately validates its own declared storage limits.
        AssessmentRecord::Limits limits{s.config.encoded_byte_limit,std::numeric_limits<uint32_t>::max(),
            std::numeric_limits<uint32_t>::max(),std::numeric_limits<uint32_t>::max()};
        const auto measured=AssessmentRecord::write(p->value,limits,hash_bytes,nullptr,p->digest);
        if(measured!=AssessmentRecord::Status::Ok)return measured==AssessmentRecord::Status::ResourceLimit?Status::ResourceLimit:Status::Invalid;
        p->reservation={s.next_token++,s.instance_id};out=p->reservation;s.pending=std::move(p);return Status::Ok;
    }catch(const std::bad_alloc&){return Status::ResourceLimit;}catch(...){return Status::Unknown;}
}
AssessmentPublication::Status AssessmentPublication::commit(Reservation reservation,const AssessmentCompletionLog& log,
    const AssessmentCompletionLog::Receipt& receipt)noexcept {
    auto& s=*impl_;if(s.state!=Status::Ok)return s.state;
    if(!s.matches(reservation))return Status::Stale;
    auto& p=*s.pending;
    if(receipt.record_digest!=p.digest||receipt.assessment_id!=AssessmentRecord::assessment_id(p.value.identity)||
       receipt.epoch!=p.value.identity.epoch||receipt.sequence!=p.value.identity.sequence||
       receipt.commit_journal_sequence<=s.published||!log.confirms(receipt,s.chain))return Status::Invalid;
    try {
        if(!p.lifecycle){
            auto window=s.windows.find(p.target);auto reg=s.registers.find(p.value.process_entity);
            static_assert(std::is_nothrow_move_assignable_v<EpistemicMultiValueRegister>);
            if(window!=s.windows.end())window->second=std::move(p.window.mapped());
            else if(!s.windows.insert(std::move(p.window)).inserted){s.state=Status::Unknown;return s.state;}
            if(reg!=s.registers.end())reg->second=std::move(p.reg.mapped());
            else if(!s.registers.insert(std::move(p.reg)).inserted){s.state=Status::Unknown;return s.state;}
            for(auto it=s.windows.begin();it!=s.windows.end();){auto& entries=it->second;
                entries.erase(std::remove_if(entries.begin(),entries.end(),[&](const auto& item){return item.occurred_at_ns<p.cutoff;}),entries.end());
                if(entries.empty())it=s.windows.erase(it);else ++it;
            }
        }
        s.published=receipt.commit_journal_sequence;s.chain=receipt.next_context_digest;s.time=p.value.identity.evaluation_boottime_ns;
        s.pending.reset();return Status::Ok;
    }catch(...){s.state=Status::Unknown;return s.state;}
}
} // namespace kargus::assess
