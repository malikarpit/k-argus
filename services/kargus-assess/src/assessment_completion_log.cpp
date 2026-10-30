#include "kargus/assess/assessment_completion_log.hpp"
#include "blake3.h"
#include <algorithm>
#include <array>
#include <limits>

namespace kargus::assess {
namespace {
using Log=AssessmentCompletionLog;using Status=Log::Status;using Digest=Log::Digest;
using Entry=ReceivingJournal::Entry;using Kind=ReceivingJournal::Kind;
void number(blake3_hasher& h,uint64_t n){std::array<uint8_t,8> bytes{};
    for(size_t i=0;i<bytes.size();++i){bytes[i]=static_cast<uint8_t>(n>>(8*i));}
    blake3_hasher_update(&h,bytes.data(),bytes.size());
}
Digest seed(const Digest& checkpoint){
    static constexpr char domain[]="kargus.local.analytical.genesis.v1";blake3_hasher h;blake3_hasher_init(&h);
    blake3_hasher_update(&h,domain,sizeof(domain)-1);blake3_hasher_update(&h,checkpoint.data(),checkpoint.size());
    Digest out{};blake3_hasher_finalize(&h,out.data(),out.size());return out;
}
Digest next_context(const Digest& prior,const Digest& assessment,const Digest& record,uint64_t sequence,uint64_t now){
    static constexpr char domain[]="kargus.local.assessment.transition.v1";blake3_hasher h;blake3_hasher_init(&h);
    blake3_hasher_update(&h,domain,sizeof(domain)-1);for(const auto* p:{&prior,&assessment,&record})blake3_hasher_update(&h,p->data(),p->size());
    number(h,sequence);number(h,now);Digest out{};blake3_hasher_finalize(&h,out.data(),out.size());return out;
}
bool same_ref(const EvidenceArchive::ArchiveRef& a,const EvidenceArchive::ArchiveRef& b){
    return a.absolute_offset==b.absolute_offset&&a.generation==b.generation&&a.length==b.length&&a.digest==b.digest;
}
bool same_revision(RetainedState::RevisionRef a,RetainedState::RevisionRef b){return a.slot==b.slot&&a.reserved==b.reserved&&a.generation==b.generation;}
bool same_identity(const AssessmentRecord::Identity& a,const AssessmentRecord::Identity& b){
    return a.context==b.context&&a.signer==b.signer&&a.payload==b.payload&&a.epoch==b.epoch&&a.sequence==b.sequence&&
        a.evaluation_boottime_ns==b.evaluation_boottime_ns&&same_ref(a.archive,b.archive)&&same_revision(a.revision,b.revision);
}
bool same_primary(const Entry& a,const Entry& b){
    return same_ref(a.evidence,b.evidence)&&same_revision(a.revision,b.revision)&&a.signer==b.signer&&
        a.producer_epoch==b.producer_epoch&&a.producer_sequence==b.producer_sequence&&a.payload_digest==b.payload_digest&&
        a.observed_boottime_ns==b.observed_boottime_ns&&a.facts==b.facts;
}
Status record_status(AssessmentRecord::Status s){
    if(s==AssessmentRecord::Status::ResourceLimit||s==AssessmentRecord::Status::AllocationFailure)return Status::ResourceLimit;
    return s==AssessmentRecord::Status::Ok?Status::Ok:Status::Invalid;
}

constexpr uint64_t prefix_header_bytes=232,prefix_row_bytes=400;
constexpr std::array<uint8_t,8> prefix_magic{'K','C','M','P','R','E','0','1'};
struct PrefixHeader {
    uint64_t total{},generation{},cut{},snapshot{};
    RecoveryContext context;Digest initial{},chain{};
    uint64_t last_sequence{},last_time{},count{};
};
struct PrefixWire {
    ReceivingCheckpoint::Read read{};ReceivingCheckpoint::Write write{};void* context{};
    uint64_t remaining{};Status status{Status::Corrupt};
    bool bytes(std::span<uint8_t> value){
        if(value.size()>remaining)return false;
        if(read?!read(context,value):!write(context,value)){status=Status::Unknown;return false;}
        remaining-=value.size();return true;
    }
    bool number(uint64_t& value,size_t width){std::array<uint8_t,8> data{};
        if(!read)for(size_t i=0;i<width;++i)data[i]=static_cast<uint8_t>(value>>(8*i));
        if(!bytes(std::span<uint8_t>(data).first(width)))return false;
        if(read){value=0;for(size_t i=0;i<width;++i)value|=uint64_t{data[i]}<<(8*i);}return true;
    }
    bool u64(uint64_t& value){return number(value,8);}
    bool u32(uint32_t& value){uint64_t n=value;if(!number(n,4))return false;value=static_cast<uint32_t>(n);return true;}
    bool boot(std::array<char,36>& value){return bytes({reinterpret_cast<uint8_t*>(value.data()),value.size()});}
};
bool prefix_header(PrefixWire& w,PrefixHeader& h){auto magic=prefix_magic;uint32_t version=1;
    return w.bytes(magic)&&magic==prefix_magic&&w.u32(version)&&version==1&&w.u64(h.total)&&w.u64(h.generation)&&
        w.u64(h.cut)&&w.u64(h.snapshot)&&w.boot(h.context.boot)&&w.bytes(h.context.configuration)&&w.bytes(h.context.model)&&
        w.bytes(h.initial)&&w.bytes(h.chain)&&w.u64(h.last_sequence)&&w.u64(h.last_time)&&w.u64(h.count);
}
bool prefix_identity(PrefixWire& w,AssessmentRecord::Identity& i){
    return w.boot(i.context.boot)&&w.bytes(i.context.configuration)&&w.bytes(i.context.model)&&w.bytes(i.signer)&&w.bytes(i.payload)&&
        w.u64(i.epoch)&&w.u64(i.sequence)&&w.u64(i.evaluation_boottime_ns)&&w.u64(i.archive.absolute_offset)&&
        w.u64(i.archive.generation)&&w.u32(i.archive.length)&&w.bytes(i.archive.digest)&&
        w.u32(i.revision.slot)&&w.u32(i.revision.reserved)&&w.u64(i.revision.generation);
}
bool prefix_receipt(PrefixWire& w,Log::Receipt& r){
    return w.bytes(r.assessment_id)&&w.bytes(r.record_digest)&&w.bytes(r.next_context_digest)&&w.u64(r.epoch)&&w.u64(r.sequence)&&
        w.u64(r.first_journal_sequence)&&w.u64(r.commit_journal_sequence)&&w.u64(r.completed_boottime_ns);
}
struct FrameReader {std::span<const uint8_t> bytes;size_t at{};};
bool read_frame(void* raw,std::span<uint8_t> out){auto& r=*static_cast<FrameReader*>(raw);
    if(out.size()>r.bytes.size()-r.at)return false;
    std::copy_n(r.bytes.begin()+static_cast<std::ptrdiff_t>(r.at),out.size(),out.begin());r.at+=out.size();return true;
}
} // namespace
struct AssessmentCompletionLog::Impl {
    static constexpr size_t domains=LocalV2Replay::domains,recent=LocalV2Replay::recent;
    struct Domain {bool used{};Digest signer{};uint64_t epoch{},sequence{},count{},cursor{};std::array<Receipt,recent> receipts{};};
    ReceivingJournal& journal;RecoveryContext context;ReceivingCheckpoint::Descriptor base;
    AssessmentRecord::Limits limits;std::span<uint8_t> scratch;
    // Only metadata for the already bounded work window. The journal and
    // immutable result prefix retain the evidence; this queue evicts none.
    struct PendingInputs {
        struct Input {AssessmentRecord::Identity identity;uint64_t admission{},completion{},time{};};
        std::array<Input,RuntimeReceivingParticipant::kWorkSlots> rows{};
        size_t head{},size{};uint64_t last_admission{};
        bool push(const AssessmentRecord::Identity& identity,uint64_t admission,uint64_t completion,uint64_t time)noexcept{
            if(size==rows.size()||admission<=last_admission||completion>=admission||identity.evaluation_boottime_ns<time)return false;
            rows[(head+size)%rows.size()]={identity,admission,completion,time};++size;last_admission=admission;return true;
        }
        bool matches(const AssessmentRecord::Value& value)const noexcept{
            if(!size)return false;
            const auto& row=rows[head];return same_identity(value.identity,row.identity)&&
                value.input.graph_admission_cut==row.admission&&value.input.analytical_completion_cut==row.completion;
        }
        void pop()noexcept{rows[head]={};head=(head+1)%rows.size();--size;}
    } pending;
    std::array<Domain,domains> index{};
    Digest initial{},chain{};uint64_t last_sequence{},last_time{},count{},observed_next{};
    Status state{Status::Unknown};bool visiting{};
    const ReceivingCheckpoint* prefix_storage{};
    std::optional<ReceivingCheckpoint::Descriptor> prefix;
    uint64_t expected_checkpoint_snapshot{};
    LocalV2Replay::Snapshot primary_upper_bound{};
    bool visitor_proof{};Receipt visitor_receipt{};Digest visitor_prior{};
    Impl(ReceivingJournal& log,const ReceiverCheckpoint::CommittedCut& cut,const AssessmentRecord::Limits& bounds,std::span<uint8_t> bytes,
        const ReceivingCheckpoint* source=nullptr,const ReceivingCheckpoint::Descriptor* descriptor=nullptr,uint64_t expected_snapshot=0)
        :journal(log),context(cut.binding().context),base(cut.checkpoint()),limits(bounds),scratch(bytes),prefix_storage(source),expected_checkpoint_snapshot(expected_snapshot),primary_upper_bound(cut.binding().replay){
        if(descriptor)prefix=*descriptor;
        initial=seed(base.digest);chain=initial;
        if(prefix){
            if(!prefix_storage||prefix->generation!=base.generation||prefix->journal_cut!=base.journal_cut)return;
        }else if(base.journal_cut||cut.binding().replay.used_domains)return;
        if(!limits.encoded_bytes||!limits.rules||!limits.evidence_ids||!limits.string_bytes){state=Status::Invalid;return;}
        if(limits.encoded_bytes>scratch.size()||limits.encoded_bytes>std::numeric_limits<uint32_t>::max()){state=Status::ResourceLimit;return;}
        if(!ready())return;
        try {
            const auto checked=scan(false,nullptr,nullptr);if(checked!=Status::Ok){state=checked;return;}
            state=scan(true,nullptr,nullptr);
        }catch(const std::bad_alloc&){state=Status::ResourceLimit;}catch(...){state=Status::Unknown;}
    }
    bool ready()const noexcept {
        return journal.status()==ReceivingJournal::Status::kOk&&journal.recovery_status()==ReceivingJournal::Status::kOk&&
            journal.format()==ReceivingJournal::Format::kRecovery&&journal.checkpoint_cut()==base.journal_cut&&
            journal.first_sequence()==base.journal_cut+1&&journal.checkpoint_digest()==base.digest&&
            (!base.journal_cut||(prefix&&prefix_storage));
    }
    bool same_base(const AssessmentRecord::Value& value)const {
        const auto& b=value.input.base_checkpoint;return value.identity.context==context&&
            b.generation==base.generation&&b.journal_cut==base.journal_cut&&b.digest==base.digest;
    }
    bool admission(const AssessmentRecord::Value& value,Entry& admitted)const {
        if(!same_base(value)||!value.input.graph_admission_cut||
            journal.read(value.input.graph_admission_cut,admitted)!=ReceivingJournal::Status::kOk||admitted.kind!=Kind::kAdmissionCommitted)return false;
        const auto& i=value.identity;
        return admitted.signer==i.signer&&admitted.payload_digest==i.payload&&admitted.producer_epoch==i.epoch&&admitted.producer_sequence==i.sequence&&
            admitted.facts.prepared_boottime_ns==i.evaluation_boottime_ns&&admitted.facts.configuration==context.configuration&&
            admitted.facts.model==context.model&&same_ref(admitted.evidence,i.archive)&&same_revision(admitted.revision,i.revision);
    }
    AssessmentRecord::Identity identity(const Entry& entry)const {
        AssessmentRecord::Identity i;i.context=context;i.signer=entry.signer;i.payload=entry.payload_digest;
        i.epoch=entry.producer_epoch;i.sequence=entry.producer_sequence;i.evaluation_boottime_ns=entry.facts.prepared_boottime_ns;
        i.archive=entry.evidence;i.revision=entry.revision;return i;
    }
    Domain* domain(const Digest& signer){for(auto& d:index)if(d.used&&d.signer==signer)return &d;return nullptr;}
    Domain* unused(){for(auto& d:index)if(!d.used)return &d;return nullptr;}
    void add(const Digest& signer,const Receipt& receipt)noexcept {
        auto* d=domain(signer);if(!d){d=unused();d->used=true;d->signer=signer;}
        d->epoch=receipt.epoch;d->sequence=receipt.sequence;++d->count;
        d->receipts[d->cursor++%recent]=receipt;++count;
        chain=receipt.next_context_digest;last_sequence=receipt.commit_journal_sequence;last_time=receipt.completed_boottime_ns;
    }
    Status synchronize(){
        if(!ready()||journal.next_sequence()<observed_next)return state=Status::Unknown;
        for(auto seq=observed_next;seq<journal.next_sequence();++seq){Entry row{};
            if(journal.read(seq,row)!=ReceivingJournal::Status::kOk)return state=Status::Corrupt;
            // A second writer's result changes our logical preimage. Require an
            // explicit reload, rather than silently overwriting its context.
            if(row.kind==Kind::kAssessmentResultFragment||row.kind==Kind::kAssessmentResultCommitted)return state=Status::Unknown;
            if(row.kind==Kind::kAdmissionCommitted&&
               (row.facts.configuration!=context.configuration||row.facts.model!=context.model||
                !pending.push(identity(row),seq,last_sequence,last_time)))return state=Status::Corrupt;
        }
        observed_next=journal.next_sequence();return Status::Ok;
    }
    struct ScanState {
        Impl* owner;bool load;Visitor visitor;void* visitor_context;
        Digest cursor{};uint64_t previous{},time{},total{};PendingInputs pending{};
        struct Prior {uint64_t sequence{},time{};};
        std::array<Prior,RuntimeReceivingParticipant::kWorkSlots> recent_inputs{};size_t prior_count{},prior_cursor{};
        bool original_prefix_input(const AssessmentRecord::Value& value)const noexcept{
            if(value.input.graph_admission_cut<=pending.last_admission)return false;
            Prior original{};
            for(const auto& row:recent_inputs)if(row.sequence<value.input.graph_admission_cut&&row.sequence>original.sequence)original=row;
            // With 32 FIFO work slots, at most 31 preceding completions can
            // postdate this admission. A missing predecessor in a full cache
            // therefore cannot be guessed to mean the genesis context.
            if(!original.sequence&&prior_count==recent_inputs.size())return false;
            return value.input.analytical_completion_cut==original.sequence&&value.identity.evaluation_boottime_ns>=original.time;
        }
        struct Seen {bool used{};Digest signer{};uint64_t epoch{},sequence{};};std::array<Seen,domains> seen{};
        Status accept(const AssessmentRecord::Value& value,const Receipt& receipt,uint64_t bytes,bool checkpointed){
            if(value.identity.context!=owner->context||receipt.assessment_id!=AssessmentRecord::assessment_id(value.identity)||
               receipt.epoch!=value.identity.epoch||receipt.sequence!=value.identity.sequence||
               !receipt.first_journal_sequence||receipt.first_journal_sequence>=receipt.commit_journal_sequence||
               receipt.commit_journal_sequence-receipt.first_journal_sequence!=(bytes+ReceivingJournal::kKeyFragmentBytes-1)/ReceivingJournal::kKeyFragmentBytes||
               value.input.graph_admission_cut>=receipt.first_journal_sequence||
               (checkpointed?!original_prefix_input(value):!pending.matches(value))||
               receipt.completed_boottime_ns<value.identity.evaluation_boottime_ns||receipt.completed_boottime_ns<time||
               next_context(cursor,receipt.assessment_id,receipt.record_digest,receipt.commit_journal_sequence,receipt.completed_boottime_ns)!=receipt.next_context_digest)
                return Status::Corrupt;
            if(checkpointed){
                const LocalV2Replay::Watermark* primary=nullptr;
                for(const auto& row:owner->primary_upper_bound.watermarks)if(row.used&&row.signer==value.identity.signer){primary=&row;break;}
                if(!primary||value.identity.epoch>primary->epoch||
                   (value.identity.epoch==primary->epoch&&value.identity.sequence>primary->sequence)||
                   (value.identity.epoch==primary->epoch&&value.identity.sequence==primary->sequence&&value.identity.payload!=primary->payload))return Status::Corrupt;
            }
            Seen* stream=nullptr;for(auto& row:seen)if(row.used&&row.signer==value.identity.signer){stream=&row;break;}
            if(!stream){for(auto& row:seen)if(!row.used){stream=&row;row.used=true;row.signer=value.identity.signer;break;}}
            if(!stream||receipt.epoch<stream->epoch||(receipt.epoch==stream->epoch&&receipt.sequence<=stream->sequence)||total==std::numeric_limits<uint64_t>::max())return Status::Corrupt;
            stream->epoch=receipt.epoch;stream->sequence=receipt.sequence;++total;
            if(checkpointed)pending.last_admission=value.input.graph_admission_cut;
            else pending.pop();
            recent_inputs[prior_cursor++%recent_inputs.size()]={receipt.commit_journal_sequence,receipt.completed_boottime_ns};
            prior_count=std::min(prior_count+1,recent_inputs.size());
            const auto prior=cursor;cursor=receipt.next_context_digest;previous=receipt.commit_journal_sequence;time=receipt.completed_boottime_ns;
            if(load)owner->add(value.identity.signer,receipt);
            if(visitor){
                owner->visitor_proof=true;owner->visitor_receipt=receipt;owner->visitor_prior=prior;
                bool accepted=false;
                try{accepted=visitor(visitor_context,value,receipt);}catch(...){owner->visitor_proof=false;throw;}
                owner->visitor_proof=false;if(!accepted)return Status::Unknown;
            }
            return Status::Ok;
        }
    };
    Status read_prefix(ScanState& scan){
        if(!prefix)return Status::Ok;
        struct ReaderContext {Impl* owner;ScanState* scan;Status status{Status::Corrupt};};ReaderContext reader_ctx{this,&scan};
        const auto consume=[](void* raw,ReceivingCheckpoint::Read read,void* source){
            auto& c=*static_cast<ReaderContext*>(raw);auto& s=*c.owner;PrefixWire wire{read,nullptr,source,s.prefix->payload_bytes};PrefixHeader header;
            if(!prefix_header(wire,header)||header.total!=s.prefix->payload_bytes||header.total<prefix_header_bytes||
               header.generation!=s.base.generation||header.cut!=s.base.journal_cut||header.context!=s.context||
               (s.expected_checkpoint_snapshot&&header.snapshot!=s.expected_checkpoint_snapshot)||
               !header.snapshot||header.snapshot<s.primary_upper_bound.validated_time_floor||header.last_sequence>header.cut||header.last_time>header.snapshot||
               header.count>(header.total-prefix_header_bytes)/prefix_row_bytes||
               std::all_of(header.initial.begin(),header.initial.end(),[](auto b){return b==0;}))return false;
            s.initial=header.initial;c.scan->cursor=header.initial;
            for(uint64_t i=0;i<header.count;++i){
                uint64_t bytes{};AssessmentRecord::Identity identity;Receipt receipt;
                if(!wire.u64(bytes)||!prefix_identity(wire,identity)||!prefix_receipt(wire,receipt))return false;
                if(bytes>s.scratch.size()||bytes>s.limits.encoded_bytes){c.status=Status::ResourceLimit;return false;}
                if(bytes>wire.remaining||!wire.bytes(s.scratch.first(static_cast<size_t>(bytes))))return false;
                FrameReader frame{s.scratch.first(static_cast<size_t>(bytes)),0};AssessmentRecord::Value value;Digest digest{};
                const auto decoded=AssessmentRecord::read(identity,s.limits,bytes,read_frame,&frame,value,digest);
                if(decoded==AssessmentRecord::Status::ResourceLimit||decoded==AssessmentRecord::Status::AllocationFailure){c.status=Status::ResourceLimit;return false;}
                if(decoded!=AssessmentRecord::Status::Ok||frame.at!=bytes||digest!=receipt.record_digest||
                   receipt.commit_journal_sequence>header.cut||receipt.completed_boottime_ns>header.snapshot||
                   value.input.base_checkpoint.generation>header.generation)return false;
                c.status=c.scan->accept(value,receipt,bytes,true);if(c.status!=Status::Ok)return false;
                c.status=Status::Corrupt;
            }
            if(wire.remaining||c.scan->total!=header.count||c.scan->previous!=header.last_sequence||c.scan->time!=header.last_time||c.scan->cursor!=header.chain)return false;
            c.status=Status::Ok;return true;
        };
        const auto loaded=prefix_storage->restore(*prefix,consume,&reader_ctx);
        return loaded==ReceivingCheckpoint::Status::kOk?reader_ctx.status:reader_ctx.status==Status::Ok?Status::Corrupt:reader_ctx.status;
    }
    Status scan(bool load,Visitor visitor,void* visitor_context){
        if(!ready())return Status::Unknown;
        const auto end=journal.next_sequence();ScanState scan{this,load,visitor,visitor_context};scan.cursor=initial;
        const auto prefix_status=read_prefix(scan);if(prefix_status!=Status::Ok)return prefix_status;
        struct Group {bool active{};Entry first{};uint32_t encoded{},filled{},fragments{};uint64_t sequence{};} group;
        for(auto seq=journal.first_sequence();seq<end;++seq){Entry row{};
            if(journal.read(seq,row)!=ReceivingJournal::Status::kOk)return Status::Corrupt;
            if(row.kind==Kind::kAssessmentResultFragment){const auto& f=row.result_fragment;
                if(!group.active){
                    if(row.transaction!=seq||f.offset)return Status::Corrupt;
                    if(f.encoded_bytes>scratch.size()||f.encoded_bytes>limits.encoded_bytes)return Status::ResourceLimit;
                    group.active=true;group.first=row;group.encoded=f.encoded_bytes;group.sequence=seq;
                }
                if(row.transaction!=group.first.transaction||!same_primary(row,group.first)||f.encoded_bytes!=group.encoded||
                   f.offset!=group.filled||f.length>group.encoded-group.filled)return Status::Corrupt;
                std::copy_n(f.bytes.begin(),f.length,scratch.begin()+group.filled);group.filled+=f.length;++group.fragments;continue;
            }
            if(row.kind!=Kind::kAssessmentResultCommitted){
                if(group.active)return Status::Corrupt;
                if(row.kind==Kind::kAdmissionCommitted&&
                   (row.facts.configuration!=context.configuration||row.facts.model!=context.model||
                    !scan.pending.push(identity(row),seq,scan.previous,scan.time)))return Status::Corrupt;
                continue;
            }
            const auto& c=row.result_completion;
            if(!group.active||row.transaction!=group.first.transaction||!same_primary(row,group.first)||
                c.encoded_bytes!=group.encoded||group.filled!=group.encoded||c.fragments!=group.fragments)return Status::Corrupt;
            FrameReader reader{scratch.first(group.encoded),0};AssessmentRecord::Value value;Digest digest{};
            const auto decoded=AssessmentRecord::read(identity(group.first),limits,group.encoded,read_frame,&reader,value,digest);
            if(decoded==AssessmentRecord::Status::ResourceLimit||decoded==AssessmentRecord::Status::AllocationFailure)return Status::ResourceLimit;
            if(decoded!=AssessmentRecord::Status::Ok||reader.at!=group.encoded||digest!=c.record_digest)return Status::Corrupt;
            Entry admitted{};
            if(!admission(value,admitted)||!same_primary(admitted,group.first)||
                c.prior_context_digest!=scan.cursor)return Status::Corrupt;
            Receipt receipt{AssessmentRecord::assessment_id(value.identity),digest,c.next_context_digest,value.identity.epoch,value.identity.sequence,
                group.sequence,seq,c.completed_boottime_ns};
            const auto accepted=scan.accept(value,receipt,group.encoded,false);if(accepted!=Status::Ok)return accepted;
            group={};
        }
        if(group.active)return Status::Unknown;
        if(end!=journal.next_sequence()||!ready())return Status::Unknown;
        if(load){chain=scan.cursor;last_sequence=scan.previous;last_time=scan.time;observed_next=end;pending=scan.pending;}
        return Status::Ok;
    }
};
AssessmentCompletionLog::AssessmentCompletionLog(ReceivingJournal& journal,const ReceiverCheckpoint::CommittedCut& selected,
    const AssessmentRecord::Limits& limits,std::span<uint8_t> scratch)
    :impl_(std::make_unique<Impl>(journal,selected,limits,scratch)){}
AssessmentCompletionLog::AssessmentCompletionLog(ReceivingJournal& journal,const ReceiverCheckpoint::CommittedCut& selected,
    const AssessmentRecord::Limits& limits,std::span<uint8_t> scratch,
    const ReceivingCheckpoint& prefix_storage,const ReceivingCheckpoint::Descriptor& prefix,uint64_t expected_snapshot)
    :impl_(std::make_unique<Impl>(journal,selected,limits,scratch,&prefix_storage,&prefix,expected_snapshot)){}
AssessmentCompletionLog::~AssessmentCompletionLog()=default;
bool AssessmentCompletionLog::binds(const ReceivingJournal& journal)const noexcept{return &impl_->journal==&journal;}
AssessmentCompletionLog::Status AssessmentCompletionLog::status()const noexcept{return impl_->state;}
AssessmentCompletionLog::Digest AssessmentCompletionLog::context_digest()const noexcept{return impl_->chain;}
uint64_t AssessmentCompletionLog::last_completion_sequence()const noexcept{return impl_->last_sequence;}
uint64_t AssessmentCompletionLog::stored_count()const noexcept{return impl_->count;}
size_t AssessmentCompletionLog::allocated_metadata_bytes()const noexcept{return sizeof(Impl);}
AssessmentCompletionLog::Status AssessmentCompletionLog::inspect_input(const AssessmentRecord::Identity& identity,AssessmentRecord::InputContext& out){
    auto& s=*impl_;if(s.state!=Status::Ok)return s.state;
    if(s.visiting)return Status::Unknown;
    if(s.synchronize()!=Status::Ok)return s.state;
    for(size_t i=0;i<s.pending.size;++i){const auto& row=s.pending.rows[(s.pending.head+i)%s.pending.rows.size()];
        if(same_identity(identity,row.identity)){
            out={{s.base.generation,s.base.journal_cut,s.base.digest},row.admission,row.completion};return Status::Ok;
        }
    }
    return Status::Invalid;
}
AssessmentCompletionLog::Status AssessmentCompletionLog::inspect_input(const ObservationAssessmentWork& work,
    AssessmentRecord::Identity& identity,AssessmentRecord::InputContext& out){
    auto& s=*impl_;if(s.state!=Status::Ok)return s.state;
    if(s.visiting)return Status::Unknown;
    if(s.synchronize()!=Status::Ok)return s.state;
    blake3_hasher hash;blake3_hasher_init(&hash);
    blake3_hasher_update(&hash,work.verified_signer_key_id.data(),work.verified_signer_key_id.size());
    Digest signer{};blake3_hasher_finalize(&hash,signer.data(),signer.size());
    for(size_t n=0;n<s.pending.size;++n){const auto& row=s.pending.rows[(s.pending.head+n)%s.pending.rows.size()];const auto& i=row.identity;
        if(i.signer==signer&&i.epoch==work.producer_epoch&&i.sequence==work.producer_sequence&&
           i.evaluation_boottime_ns==work.prepared_boottime_ns&&same_revision(i.revision,work.revision)&&
           i.archive.absolute_offset==work.evidence.append_log_offset&&i.archive.generation==work.evidence.archive_generation&&
           i.archive.length==work.evidence.length&&i.archive.digest==work.evidence.digest){
            identity=i;out={{s.base.generation,s.base.journal_cut,s.base.digest},row.admission,row.completion};return Status::Ok;
        }
    }
    return Status::Invalid;
}
AssessmentCompletionLog::Status AssessmentCompletionLog::store(const AssessmentRecord::Value& value,uint64_t now,Receipt& out){
    auto& s=*impl_;if(s.state!=Status::Ok)return s.state;
    if(s.visiting)return Status::Unknown;
    if(s.synchronize()!=Status::Ok)return s.state;
    uint64_t bytes{};const auto sized=AssessmentRecord::encoded_size(value,s.limits,bytes);
    if(sized!=AssessmentRecord::Status::Ok)return record_status(sized);
    if(bytes>s.scratch.size()||bytes>std::numeric_limits<uint32_t>::max())return Status::ResourceLimit;
    if(value.identity.context!=s.context)return Status::Invalid;
    struct Writer {std::span<uint8_t> bytes;size_t at{};} writer{s.scratch.first(static_cast<size_t>(bytes)),0};
    const auto write=[](void* raw,std::span<const uint8_t> data){auto& w=*static_cast<Writer*>(raw);
        if(data.size()>w.bytes.size()-w.at)return false;
        std::copy(data.begin(),data.end(),w.bytes.begin()+static_cast<std::ptrdiff_t>(w.at));w.at+=data.size();return true;
    };
    Digest digest{};const auto encoded=AssessmentRecord::write(value,s.limits,write,&writer,digest);
    if(encoded!=AssessmentRecord::Status::Ok)return record_status(encoded);
    const auto assessment=AssessmentRecord::assessment_id(value.identity);
    auto* stream=s.domain(value.identity.signer);
    if(stream){
        for(const auto& old:stream->receipts)if(old.commit_journal_sequence&&old.epoch==value.identity.epoch&&old.sequence==value.identity.sequence){
            if(old.assessment_id!=assessment||old.record_digest!=digest)return Status::Conflict;
            out=old;return Status::AlreadyStored;
        }
        if(value.identity.epoch<stream->epoch||(value.identity.epoch==stream->epoch&&value.identity.sequence<=stream->sequence))return Status::NotRetained;
    }else if(!s.unused())return Status::ResourceLimit;
    if(!s.same_base(value))return Status::Invalid;
    if(now<value.identity.evaluation_boottime_ns||now<s.last_time||!s.pending.matches(value)||
        s.count==std::numeric_limits<uint64_t>::max())return Status::Invalid;
    Entry admission{};if(!s.admission(value,admission))return Status::Invalid;
    const uint64_t fragments=(bytes+ReceivingJournal::kKeyFragmentBytes-1)/ReceivingJournal::kKeyFragmentBytes;
    if(fragments>=std::numeric_limits<uint32_t>::max())return Status::ResourceLimit;
    ReceivingJournal::Reservation reserved{};
    const auto preparation=s.journal.reserve(static_cast<uint32_t>(fragments+1),reserved);
    if(preparation!=ReceivingJournal::Status::kOk)return preparation==ReceivingJournal::Status::kResourceLimit?Status::ResourceLimit:Status::Unknown;
    const auto first=s.journal.next_sequence();Receipt receipt{assessment,digest,{},value.identity.epoch,value.identity.sequence,
        first,first+fragments,now};
    receipt.next_context_digest=next_context(s.chain,assessment,digest,receipt.commit_journal_sequence,now);
    const auto failed=[&](){(void)s.journal.cancel(reserved);s.state=Status::Unknown;return Status::Unknown;};
    for(uint32_t offset=0;offset<bytes;){
        auto row=admission;row.transaction=first;row.kind=Kind::kAssessmentResultFragment;
        auto& fragment=row.result_fragment;fragment.encoded_bytes=static_cast<uint32_t>(bytes);fragment.offset=offset;
        fragment.length=static_cast<uint32_t>(std::min<uint64_t>(ReceivingJournal::kKeyFragmentBytes,bytes-offset));
        std::copy_n(s.scratch.begin()+offset,fragment.length,fragment.bytes.begin());
        uint64_t sequence{};
        if(s.journal.append(reserved,row,sequence)!=ReceivingJournal::Status::kOk||sequence!=first+offset/ReceivingJournal::kKeyFragmentBytes)return failed();
        offset+=fragment.length;
    }
    auto committed=admission;committed.transaction=first;committed.kind=Kind::kAssessmentResultCommitted;
    auto& completion=committed.result_completion;completion.encoded_bytes=static_cast<uint32_t>(bytes);
    completion.fragments=static_cast<uint32_t>(fragments);completion.record_digest=digest;completion.prior_context_digest=s.chain;
    completion.next_context_digest=receipt.next_context_digest;completion.completed_boottime_ns=now;
    uint64_t sequence{};
    if(s.journal.append(reserved,committed,sequence)!=ReceivingJournal::Status::kOk||sequence!=receipt.commit_journal_sequence)return failed();
    s.pending.pop();s.add(value.identity.signer,receipt);s.observed_next=s.journal.next_sequence();out=receipt;return Status::Ok;
}
AssessmentCompletionLog::Digest AssessmentCompletionLog::genesis_context_digest(const ReceiverCheckpoint::CommittedCut& selected)noexcept {
    return seed(selected.checkpoint().digest);
}
bool AssessmentCompletionLog::confirms(const Receipt& receipt,const Digest& expected_prior)const noexcept {
    const auto& s=*impl_;
    if(s.state!=Status::Ok||!s.ready()||!receipt.first_journal_sequence||
       receipt.commit_journal_sequence>=s.observed_next||receipt.first_journal_sequence>=receipt.commit_journal_sequence)return false;
    if(s.visitor_proof)return receipt==s.visitor_receipt&&expected_prior==s.visitor_prior;
    if(receipt.commit_journal_sequence<=s.base.journal_cut&&s.prefix){
        struct Proof {Impl* owner;const Receipt* receipt;const Digest* prior;bool found{};} proof{impl_.get(),&receipt,&expected_prior};
        const auto find=[](void* raw,const AssessmentRecord::Value&,const Receipt& candidate){
            auto& p=*static_cast<Proof*>(raw);
            if(candidate==*p.receipt&&p.owner->visitor_prior==*p.prior)p.found=true;
            return true;
        };
        try{return impl_->scan(false,find,&proof)==Status::Ok&&proof.found;}catch(...){return false;}
    }
    Entry row{};if(s.journal.read(receipt.commit_journal_sequence,row)!=ReceivingJournal::Status::kOk||
        row.kind!=Kind::kAssessmentResultCommitted||row.transaction!=receipt.first_journal_sequence||
        row.producer_epoch!=receipt.epoch||row.producer_sequence!=receipt.sequence||
        row.result_completion.record_digest!=receipt.record_digest||row.result_completion.prior_context_digest!=expected_prior||
        row.result_completion.next_context_digest!=receipt.next_context_digest||row.result_completion.completed_boottime_ns!=receipt.completed_boottime_ns||
        row.result_completion.fragments!=receipt.commit_journal_sequence-receipt.first_journal_sequence)return false;
    return AssessmentRecord::assessment_id(s.identity(row))==receipt.assessment_id&&
        next_context(expected_prior,receipt.assessment_id,receipt.record_digest,receipt.commit_journal_sequence,receipt.completed_boottime_ns)==receipt.next_context_digest;
}
AssessmentCompletionLog::Status AssessmentCompletionLog::save_checkpoint(ReceivingCheckpoint& storage,uint64_t generation,
    uint64_t snapshot,const std::optional<ReceivingCheckpoint::Descriptor>& protected_prefix,ReceivingCheckpoint::Descriptor& out){
    out={};auto& s=*impl_;if(s.state!=Status::Ok)return s.state;
    if(s.visiting)return Status::Unknown;
    if(s.synchronize()!=Status::Ok)return s.state;
    if(storage.status()!=ReceivingCheckpoint::Status::kOk)return Status::Unknown;
    if(generation<=s.base.generation||!snapshot||snapshot<s.last_time||snapshot<s.primary_upper_bound.validated_time_floor)return Status::Invalid;
    if(s.prefix_storage==&storage&&s.prefix&&(!protected_prefix||*protected_prefix!=*s.prefix))return Status::Invalid;
    try {
        struct Size {const AssessmentRecord::Limits* limits;uint64_t bytes{prefix_header_bytes},count{};Status status{Status::Ok};} size{&s.limits};
        const auto measure=[](void* raw,const AssessmentRecord::Value& value,const Receipt&){
            auto& n=*static_cast<Size*>(raw);uint64_t bytes{};
            if(AssessmentRecord::encoded_size(value,*n.limits,bytes)!=AssessmentRecord::Status::Ok||
               n.bytes>std::numeric_limits<uint64_t>::max()-prefix_row_bytes||bytes>std::numeric_limits<uint64_t>::max()-n.bytes-prefix_row_bytes){n.status=Status::ResourceLimit;return false;}
            n.bytes+=prefix_row_bytes+bytes;++n.count;return true;
        };
        const auto measured=s.scan(false,measure,&size);if(measured!=Status::Ok)return size.status!=Status::Ok?size.status:measured;
        if(size.count!=s.count||s.journal.next_sequence()!=s.observed_next)return Status::Unknown;
        if(size.bytes>storage.file_byte_ceiling()/2-256)return Status::ResourceLimit;
        PrefixHeader header{size.bytes,generation,s.journal.next_sequence()-1,snapshot,s.context,s.initial,s.chain,s.last_sequence,s.last_time,s.count};
        struct Context {Impl* owner;PrefixHeader header;Status status{Status::Unknown};};Context context{&s,header};
        const auto produce=[](void* raw,ReceivingCheckpoint::Write write,void* target){
            auto& c=*static_cast<Context*>(raw);PrefixWire wire{nullptr,write,target,c.header.total};
            if(!prefix_header(wire,c.header))return false;
            struct Row {Impl* owner;PrefixWire* wire;Status status{Status::Unknown};} row{c.owner,&wire};
            const auto emit=[](void* opaque,const AssessmentRecord::Value& value,const Receipt& receipt){
                auto& r=*static_cast<Row*>(opaque);uint64_t bytes{};auto identity=value.identity;auto stored=receipt;
                if(AssessmentRecord::encoded_size(value,r.owner->limits,bytes)!=AssessmentRecord::Status::Ok||
                   !r.wire->u64(bytes)||!prefix_identity(*r.wire,identity)||!prefix_receipt(*r.wire,stored))return false;
                const auto body=[](void* w,std::span<const uint8_t> data){
                    auto& stream=*static_cast<PrefixWire*>(w);
                    if(data.size()>stream.remaining||!stream.write(stream.context,data)){stream.status=Status::Unknown;return false;}
                    stream.remaining-=data.size();return true;
                };
                Digest digest{};const auto encoded=AssessmentRecord::write(value,r.owner->limits,body,r.wire,digest);
                if(encoded!=AssessmentRecord::Status::Ok||digest!=receipt.record_digest)return false;
                r.status=Status::Ok;return true;
            };
            c.status=c.owner->scan(false,emit,&row);
            return c.status==Status::Ok&&!wire.remaining&&c.owner->journal.next_sequence()==c.header.cut+1;
        };
        const auto saved=storage.save(generation,header.cut,header.total,produce,&context,protected_prefix,out);
        if(saved!=ReceivingCheckpoint::Status::kOk){out={};return context.status==Status::Corrupt?Status::Corrupt:Status::Unknown;}
        if(storage.validate(out)!=ReceivingCheckpoint::Status::kOk){out={};return Status::Corrupt;}
        return Status::Ok;
    }catch(const std::bad_alloc&){return Status::ResourceLimit;}catch(...){return Status::Unknown;}
}
AssessmentCompletionLog::Status AssessmentCompletionLog::visit_stored(Visitor visitor,void* context){
    auto& s=*impl_;if(s.state!=Status::Ok)return s.state;
    if(!visitor||s.visiting)return Status::Invalid;
    if(s.synchronize()!=Status::Ok)return s.state;
    try {
        s.visiting=true;const auto validated=s.scan(false,nullptr,nullptr);
        if(validated!=Status::Ok){s.visiting=false;s.state=validated;return validated;}
        const auto visited=s.scan(false,visitor,context);s.visiting=false;return visited;
    }catch(const std::bad_alloc&){s.visiting=false;return Status::ResourceLimit;}
    catch(...){s.visiting=false;return Status::Unknown;}
}
} // namespace kargus::assess
