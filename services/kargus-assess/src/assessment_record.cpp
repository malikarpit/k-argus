#include "kargus/assess/assessment_record.hpp"
#include "kargus/assess/durable_receiving.hpp"
#include "kargus/assess/proto_decoder.hpp"
#include "blake3.h"
#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <limits>
#include <new>
#include <type_traits>

namespace kargus::assess {
namespace {
using C=AssessmentRecord;using Status=C::Status;using Digest=C::Digest;
constexpr std::array<uint8_t,8> magic{'K','A','S','R','E','S','0','1'};
static_assert(sizeof(double)==8&&std::numeric_limits<double>::is_iec559);
bool nonzero(const Digest& d){return std::any_of(d.begin(),d.end(),[](auto b){return b!=0;});}
bool valid_boot(const std::array<char,36>& boot){
    bool used=false;for(size_t i=0;i<boot.size();++i){const char c=boot[i];
        if(i==8||i==13||i==18||i==23){if(c!='-')return false;}
        else {if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return false;used=used||c!='0';}
    }return used;
}
bool valid_identity(const C::Identity& i){
    return valid_boot(i.context.boot)&&nonzero(i.context.configuration)&&nonzero(i.context.model)&&
        nonzero(i.signer)&&nonzero(i.payload)&&i.epoch&&i.sequence&&i.evaluation_boottime_ns&&
        i.archive.absolute_offset&&i.archive.generation&&i.archive.length&&i.archive.length<=ProtoDecoder::MAX_FRAME_SIZE&&
        nonzero(i.archive.digest)&&!i.revision.reserved&&(i.revision.generation||!i.revision.slot);
}
bool same_identity(const C::Identity& a,const C::Identity& b){
    return a.context==b.context&&a.signer==b.signer&&a.payload==b.payload&&a.epoch==b.epoch&&a.sequence==b.sequence&&
        a.evaluation_boottime_ns==b.evaluation_boottime_ns&&a.archive.absolute_offset==b.archive.absolute_offset&&
        a.archive.generation==b.archive.generation&&a.archive.length==b.archive.length&&a.archive.digest==b.archive.digest&&
        a.revision.slot==b.revision.slot&&a.revision.reserved==b.revision.reserved&&a.revision.generation==b.revision.generation;
}
bool probability(double p){return std::isfinite(p)&&p>=0&&p<=1;}
bool nonnegative(double p){return std::isfinite(p)&&p>=0;}
bool valid(const C::Value& v){
    if(!valid_identity(v.identity)||v.process_entity.empty()||!v.input.base_checkpoint.generation||
       !nonzero(v.input.base_checkpoint.digest)||v.input.graph_admission_cut<v.input.base_checkpoint.journal_cut||
       v.input.analytical_completion_cut>v.input.graph_admission_cut)return false;
    if(v.kind==C::Kind::RuleResults){if(v.results.empty())return false;}
    else if((v.kind!=C::Kind::NoRule&&v.kind!=C::Kind::LifecycleState)||!v.results.empty())return false;
    for(size_t i=0;i<v.results.size();++i){const auto& p=v.results[i];
        if(p.rule_id.empty()||p.target_entity_id!=v.process_entity||p.analytical_model_version.empty()||
           p.proposal_time_ns!=v.identity.evaluation_boottime_ns||p.supporting_evidence_ids.empty()||
           !probability(p.estimated_security_benefit)||!nonnegative(p.estimated_availability_impact)||
           !probability(p.certificate.predicted_security_gain)||!nonnegative(p.certificate.predicted_sla_impact))return false;
        for(size_t j=0;j<i;++j)if(v.results[j].rule_id==p.rule_id)return false;
        if(p.support_certificate){const auto& c=*p.support_certificate;const auto& o=c.fused_opinion;
            if(c.window_start_ns>c.window_end_ns||c.window_end_ns>v.identity.evaluation_boottime_ns||
               !nonnegative(c.n_eff_info)||!nonnegative(c.n_eff_low)||!nonnegative(c.n_div_fail)||!probability(c.conflict_mass)||
               !probability(o.belief)||!probability(o.disbelief)||!probability(o.uncertainty)||!probability(o.base_rate)||!o.is_valid())return false;
        }
    }return true;
}
bool valid_limits(const C::Limits& l){return l.encoded_bytes&&l.rules&&l.evidence_ids&&l.string_bytes;}

template<class W,class T> bool support(W& w,T& c){
    return w.str(c.certificate_id)&&w.str(c.target_entity_id)&&w.str(c.hypothesis)&&
        w.u64(c.window_start_ns)&&w.u64(c.window_end_ns)&&w.strings(c.evidence_ids)&&w.str(c.analytical_model_version)&&
        w.f64(c.n_eff_info)&&w.f64(c.n_eff_low)&&w.f64(c.n_div_fail)&&w.f64(c.conflict_mass)&&
        w.f64(c.fused_opinion.belief)&&w.f64(c.fused_opinion.disbelief)&&w.f64(c.fused_opinion.uncertainty)&&
        w.f64(c.fused_opinion.base_rate)&&w.str(c.verdict)&&w.str(c.canonical_digest);
}
template<class W,class T> bool proposal(W& w,T& p){
    return w.str(p.proposal_id)&&w.str(p.rule_id)&&w.str(p.target_entity_id)&&w.u32(p.action_type)&&
        w.f64(p.estimated_availability_impact)&&w.f64(p.estimated_security_benefit)&&w.strings(p.supporting_evidence_ids)&&
        w.str(p.analytical_model_version)&&w.u64(p.proposal_time_ns)&&w.str(p.certificate.target_node_id)&&
        w.str(p.certificate.proposed_action)&&w.count(p.certificate.downstream_affected_count)&&
        w.f64(p.certificate.predicted_security_gain)&&w.f64(p.certificate.predicted_sla_impact)&&
        w.u64(p.certificate.dwell_time_ms)&&w.flag(p.require_human_override)&&w.optional(p.support_certificate)&&
        w.str(p.consequence_certificate_hash);
}
template<class W,class T> bool identity(W& w,T& i){
    return w.boot(i.context.boot)&&w.raw(i.context.configuration)&&w.raw(i.context.model)&&w.raw(i.signer)&&w.raw(i.payload)&&
        w.u64(i.epoch)&&w.u64(i.sequence)&&w.u64(i.evaluation_boottime_ns)&&
        w.u64(i.archive.absolute_offset)&&w.u64(i.archive.generation)&&w.u32(i.archive.length)&&w.raw(i.archive.digest)&&
        w.u32(i.revision.slot)&&w.u32(i.revision.reserved)&&w.u64(i.revision.generation);
}
struct Writer {
    C::Limits limits;C::Write callback{};void* context{};uint64_t position{};Status status{Status::Ok};bool counting{};
    blake3_hasher hasher{};
    Writer(const C::Limits& l,C::Write cb,void* ctx,bool count=false):limits(l),callback(cb),context(ctx),counting(count){blake3_hasher_init(&hasher);}
    bool refuse(Status s){status=s;return false;}
    bool raw(std::span<const uint8_t> bytes){
        if(bytes.size()>limits.encoded_bytes-position)return refuse(Status::ResourceLimit);
        if(!counting){if(!callback(context,bytes))return refuse(Status::IoError);blake3_hasher_update(&hasher,bytes.data(),bytes.size());}
        position+=bytes.size();return true;
    }
    bool boot(const std::array<char,36>& b){return raw({reinterpret_cast<const uint8_t*>(b.data()),b.size()});}
    bool u8(uint8_t x){return raw({&x,1});}
    bool u32(uint32_t x){std::array<uint8_t,4> b{};for(size_t i=0;i<b.size();++i)b[i]=static_cast<uint8_t>(x>>(8*i));return raw(b);}
    bool u64(uint64_t x){std::array<uint8_t,8> b{};for(size_t i=0;i<b.size();++i)b[i]=static_cast<uint8_t>(x>>(8*i));return raw(b);}
    bool count(size_t x){return u64(x);}
    bool f64(double x){return u64(std::bit_cast<uint64_t>(x));}
    bool flag(bool x){return u8(x?1:0);}
    bool kind(C::Kind x){return u8(static_cast<uint8_t>(x));}
    bool str(const std::string& s){
        if(s.size()>limits.string_bytes||s.size()>std::numeric_limits<uint32_t>::max())return refuse(Status::ResourceLimit);
        return u32(static_cast<uint32_t>(s.size()))&&raw({reinterpret_cast<const uint8_t*>(s.data()),s.size()});
    }
    bool strings(const std::vector<std::string>& v){
        if(v.size()>limits.evidence_ids)return refuse(Status::ResourceLimit);
        if(!u32(static_cast<uint32_t>(v.size())))return false;
        for(const auto& s:v)if(!str(s))return false;
        return true;
    }
    bool optional(const std::optional<SupportCertificate>& c){return flag(c.has_value())&&(!c||support(*this,*c));}
    bool rows(const C::Value& value){
        if(value.results.size()>limits.rules)return refuse(Status::ResourceLimit);
        if(!u32(static_cast<uint32_t>(value.results.size())))return false;
        for(const auto& p:value.results)if(!raw(C::result_id(value.identity,p.rule_id))||!proposal(*this,p))return false;
        return true;
    }
};
struct Reader {
    C::Limits limits;C::Read callback;void* context;uint64_t remaining;Status status{Status::Ok};blake3_hasher hasher{};
    Reader(const C::Limits& l,C::Read cb,void* ctx,uint64_t bytes):limits(l),callback(cb),context(ctx),remaining(bytes){blake3_hasher_init(&hasher);}
    bool refuse(Status s){status=s;return false;}
    bool raw(std::span<uint8_t> bytes){
        if(bytes.size()>remaining)return refuse(Status::Corrupt);
        if(!callback(context,bytes))return refuse(Status::IoError);
        blake3_hasher_update(&hasher,bytes.data(),bytes.size());remaining-=bytes.size();return true;
    }
    bool boot(std::array<char,36>& b){return raw({reinterpret_cast<uint8_t*>(b.data()),b.size()});}
    bool u8(uint8_t& x){return raw({&x,1});}
    bool u32(uint32_t& x){std::array<uint8_t,4> b{};if(!raw(b))return false;x=0;for(size_t i=0;i<b.size();++i)x|=uint32_t{b[i]}<<(8*i);return true;}
    bool u64(uint64_t& x){std::array<uint8_t,8> b{};if(!raw(b))return false;x=0;for(size_t i=0;i<b.size();++i)x|=uint64_t{b[i]}<<(8*i);return true;}
    bool count(size_t& x){uint64_t n{};if(!u64(n))return false;if(n>std::numeric_limits<size_t>::max())return refuse(Status::ResourceLimit);x=static_cast<size_t>(n);return true;}
    bool f64(double& x){uint64_t bits{};if(!u64(bits))return false;x=std::bit_cast<double>(bits);return true;}
    bool flag(bool& x){uint8_t b{};if(!u8(b))return false;if(b>1)return refuse(Status::Corrupt);x=b!=0;return true;}
    bool kind(C::Kind& x){uint8_t b{};if(!u8(b))return false;if(b>2)return refuse(Status::Corrupt);x=static_cast<C::Kind>(b);return true;}
    bool str(std::string& s){uint32_t n{};if(!u32(n))return false;
        if(n>remaining)return refuse(Status::Corrupt);
        if(n>limits.string_bytes)return refuse(Status::ResourceLimit);
        s.resize(n);return raw({reinterpret_cast<uint8_t*>(s.data()),s.size()});
    }
    bool strings(std::vector<std::string>& v){uint32_t n{};if(!u32(n))return false;
        if(n>remaining/4)return refuse(Status::Corrupt);
        if(n>limits.evidence_ids)return refuse(Status::ResourceLimit);
        v.resize(n);for(auto& s:v)if(!str(s))return false;return true;
    }
    bool optional(std::optional<SupportCertificate>& c){bool present{};if(!flag(present))return false;
        if(!present){c.reset();return true;}c.emplace();return support(*this,*c);
    }
    bool rows(C::Value& value){uint32_t n{};if(!u32(n))return false;
        if(n>remaining/32)return refuse(Status::Corrupt);
        if(n>limits.rules)return refuse(Status::ResourceLimit);
        value.results.resize(n);for(auto& p:value.results){Digest stored{};
            if(!raw(stored)||!proposal(*this,p))return false;
            if(stored!=C::result_id(value.identity,p.rule_id))return refuse(Status::Corrupt);
        }return true;
    }
};
bool identity_key(Writer& w,const C::Identity& i){return w.raw(C::assessment_id(i));}
bool identity_key(Reader& r,const C::Identity& i){Digest stored{};
    return r.raw(stored)&&(stored==C::assessment_id(i)||r.refuse(Status::Corrupt));
}
template<class W,class T> bool fields(W& w,T& v){
    return identity(w,v.identity)&&identity_key(w,v.identity)&&
        w.u64(v.input.base_checkpoint.generation)&&w.u64(v.input.base_checkpoint.journal_cut)&&w.raw(v.input.base_checkpoint.digest)&&
        w.u64(v.input.graph_admission_cut)&&w.u64(v.input.analytical_completion_cut)&&
        w.kind(v.kind)&&w.flag(v.context_incomplete)&&w.str(v.process_entity)&&w.rows(v);
}
} // namespace
AssessmentRecord::Digest AssessmentRecord::assessment_id(const Identity& identity)noexcept {
    return DurableReceivingParticipant::assessment_id(identity.context,identity.signer,identity.epoch,identity.sequence,identity.payload);
}
AssessmentRecord::Digest AssessmentRecord::result_id(const Identity& identity,std::string_view rule)noexcept {
    static constexpr char domain[]="kargus.local.assessment.result.v1";
    const auto id=assessment_id(identity);std::array<uint8_t,4> length{};
    for(size_t i=0;i<length.size();++i)length[i]=static_cast<uint8_t>(rule.size()>>(8*i));
    blake3_hasher h;blake3_hasher_init(&h);blake3_hasher_update(&h,domain,sizeof(domain)-1);
    blake3_hasher_update(&h,id.data(),id.size());blake3_hasher_update(&h,length.data(),length.size());
    blake3_hasher_update(&h,rule.data(),rule.size());Digest out{};blake3_hasher_finalize(&h,out.data(),out.size());return out;
}
AssessmentRecord::Status AssessmentRecord::encoded_size(const Value& value,const Limits& limits,uint64_t& out)noexcept {
    out=0;
    if(!valid_limits(limits)||!valid(value))return Status::Invalid;
    Writer count(limits,nullptr,nullptr,true);
    if(!count.raw(magic)||!count.u64(0)||!count.u32(1)||!fields(count,value))return count.status;
    if(limits.encoded_bytes-count.position<32)return Status::ResourceLimit;
    out=count.position+32;return Status::Ok;
}
AssessmentRecord::Status AssessmentRecord::write(const Value& value,const Limits& limits,Write callback,void* context,Digest& out_digest){
    if(!callback)return Status::Invalid;
    uint64_t total{};const auto measured=encoded_size(value,limits,total);if(measured!=Status::Ok)return measured;
    try {
        auto body_limits=limits;body_limits.encoded_bytes=total-32;Writer writer(body_limits,callback,context);
        if(!writer.raw(magic)||!writer.u64(total)||!writer.u32(1)||!fields(writer,value))return writer.status;
        if(writer.position!=total-32)return Status::Invalid;
        Digest digest{};blake3_hasher_finalize(&writer.hasher,digest.data(),digest.size());
        if(!callback(context,digest))return Status::IoError;
        out_digest=digest;return Status::Ok;
    }catch(const std::bad_alloc&){return Status::AllocationFailure;}catch(...){return Status::IoError;}
}
AssessmentRecord::Status AssessmentRecord::read(const Identity& expected,const Limits& limits,uint64_t exact_bytes,
    Read callback,void* context,Value& out,Digest& out_digest){
    if(!callback||!valid_limits(limits)||!valid_identity(expected))return Status::Invalid;
    if(exact_bytes>limits.encoded_bytes)return Status::ResourceLimit;
    if(exact_bytes<52)return Status::Corrupt;
    try {
        Reader reader(limits,callback,context,exact_bytes-32);std::array<uint8_t,8> actual_magic{};uint64_t declared{};uint32_t version{};
        if(!reader.raw(actual_magic)||!reader.u64(declared)||!reader.u32(version))return reader.status;
        if(actual_magic!=magic||declared!=exact_bytes||version!=1)return Status::Corrupt;
        Value staged;
        if(!fields(reader,staged))return reader.status;
        if(reader.remaining||!valid(staged))return Status::Corrupt;
        Digest actual{},computed{};if(!callback(context,actual))return Status::IoError;
        blake3_hasher_finalize(&reader.hasher,computed.data(),computed.size());if(actual!=computed)return Status::Corrupt;
        if(!same_identity(expected,staged.identity))return Status::IdentityMismatch;
        static_assert(std::is_nothrow_move_assignable_v<Value>);
        out=std::move(staged);out_digest=computed;return Status::Ok;
    }catch(const std::bad_alloc&){return Status::AllocationFailure;}catch(...){return Status::IoError;}
}
} // namespace kargus::assess
