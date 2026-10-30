#include "kargus/assess/assessment_record.hpp"
#include "blake3.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <iostream>
#include <limits>
#include <stdexcept>

using namespace kargus::assess;
namespace {
using Codec=AssessmentRecord;using Status=Codec::Status;using Digest=Codec::Digest;
Digest hash(std::span<const uint8_t> bytes){Digest d{};blake3_hasher h;blake3_hasher_init(&h);blake3_hasher_update(&h,bytes.data(),bytes.size());blake3_hasher_finalize(&h,d.data(),d.size());return d;}
struct Buffer {
    std::vector<uint8_t> bytes;size_t position{},fail_at{std::numeric_limits<size_t>::max()};bool throw_callback{};
};
bool put(void* raw,std::span<const uint8_t> bytes){auto& b=*static_cast<Buffer*>(raw);if(b.throw_callback)throw std::runtime_error("write fault");
    if(bytes.size()>b.fail_at-b.position){return false;}
    b.bytes.insert(b.bytes.end(),bytes.begin(),bytes.end());b.position+=bytes.size();return true;}
bool get(void* raw,std::span<uint8_t> bytes){auto& b=*static_cast<Buffer*>(raw);if(b.throw_callback)throw std::runtime_error("read fault");
    if(b.position>b.bytes.size()||bytes.size()>b.bytes.size()-b.position||bytes.size()>b.fail_at-b.position)return false;
    std::copy_n(b.bytes.begin()+static_cast<std::ptrdiff_t>(b.position),bytes.size(),bytes.begin());b.position+=bytes.size();return true;}
Codec::Limits limits(){return {65536,4,100,4096};} // fixture bounds, not a qualification capacity
Codec::Value value(){
    Codec::Value v;const std::string boot="123e4567-e89b-12d3-a456-426614174000";
    std::copy(boot.begin(),boot.end(),v.identity.context.boot.begin());v.identity.context.configuration[0]=1;v.identity.context.model[0]=2;
    v.identity.signer[0]=3;v.identity.payload[0]=4;v.identity.epoch=7;v.identity.sequence=9;v.identity.evaluation_boottime_ns=1000;
    v.identity.archive={640,2,512,{}};v.identity.archive.digest[0]=5;v.identity.revision={3,0,4};
    v.input.base_checkpoint={5,20,{}};v.input.base_checkpoint.digest[0]=6;v.input.graph_admission_cut=24;v.input.analytical_completion_cut=19;
    v.kind=Codec::Kind::RuleResults;v.process_entity="process";v.context_incomplete=true;
    for(unsigned i=0;i<2;++i){ActionProposalObject p;p.proposal_id="same-display-id";p.rule_id="rule-"+std::to_string(i);
        p.target_entity_id="process";p.action_type=i?6:1;p.estimated_availability_impact=.125+i;p.estimated_security_benefit=.7-i*.2;
        p.supporting_evidence_ids={"evidence-a","evidence-b"};p.analytical_model_version="fixture-model";p.proposal_time_ns=1000;
        p.certificate={"certificate-target","CGROUP_FREEZE",3,.625,.375,500};p.require_human_override=i==0;
        p.consequence_certificate_hash="consequence-binding";
        if(i==0){SupportCertificate c;c.certificate_id="support-id";c.target_entity_id="cgroup:42";c.hypothesis="MALICIOUS";
            c.window_start_ns=100;c.window_end_ns=900;c.evidence_ids={"support-a","support-b"};c.analytical_model_version="support-model";
            c.n_eff_info=1.25;c.n_eff_low=1.125;c.n_div_fail=1.5;c.conflict_mass=.25;c.fused_opinion={.2,.3,.5,.4};
            c.verdict="CONTESTED";c.canonical_digest=c.compute_digest();p.support_certificate=c;}
        v.results.push_back(std::move(p));
    }return v;
}
Buffer encode(const Codec::Value& v){Buffer b;Digest digest{};assert(Codec::write(v,limits(),put,&b,digest)==Status::Ok);
    uint64_t size{};assert(Codec::encoded_size(v,limits(),size)==Status::Ok&&size==b.bytes.size());
    assert(hash(std::span<const uint8_t>(b.bytes).first(b.bytes.size()-32))==digest);
    assert(std::equal(digest.begin(),digest.end(),b.bytes.end()-32));b.position=0;return b;}
void complete_round_trip_and_independent_identity(){
    const auto input=value();auto bytes=encode(input);Codec::Value output;Digest digest{};
    assert(Codec::read(input.identity,limits(),bytes.bytes.size(),get,&bytes,output,digest)==Status::Ok);
    assert(output.context_incomplete&&output.results.size()==2&&output.process_entity=="process");
    assert(output.identity.archive.digest==input.identity.archive.digest&&output.identity.revision.generation==4);
    assert(output.input.graph_admission_cut==24&&output.input.analytical_completion_cut==19&&output.input.base_checkpoint.digest==input.input.base_checkpoint.digest);
    for(size_t i=0;i<2;++i){const auto& a=input.results[i];const auto& b=output.results[i];
        assert(a.proposal_id==b.proposal_id&&a.rule_id==b.rule_id&&a.target_entity_id==b.target_entity_id&&a.action_type==b.action_type);
        assert(a.estimated_availability_impact==b.estimated_availability_impact&&a.estimated_security_benefit==b.estimated_security_benefit);
        assert(a.supporting_evidence_ids==b.supporting_evidence_ids&&a.analytical_model_version==b.analytical_model_version&&a.proposal_time_ns==b.proposal_time_ns);
        assert(a.require_human_override==b.require_human_override&&a.consequence_certificate_hash==b.consequence_certificate_hash);
        assert(a.certificate.target_node_id==b.certificate.target_node_id&&a.certificate.proposed_action==b.certificate.proposed_action);
        assert(a.certificate.downstream_affected_count==b.certificate.downstream_affected_count&&a.certificate.predicted_security_gain==b.certificate.predicted_security_gain);
        assert(a.certificate.predicted_sla_impact==b.certificate.predicted_sla_impact&&a.certificate.dwell_time_ms==b.certificate.dwell_time_ms);
        assert(a.support_certificate.has_value()==b.support_certificate.has_value());
        if(a.support_certificate){const auto& x=*a.support_certificate;const auto& y=*b.support_certificate;
            assert(x.certificate_id==y.certificate_id&&x.target_entity_id==y.target_entity_id&&x.hypothesis==y.hypothesis);
            assert(x.window_start_ns==y.window_start_ns&&x.window_end_ns==y.window_end_ns&&x.evidence_ids==y.evidence_ids);
            assert(x.analytical_model_version==y.analytical_model_version&&x.n_eff_info==y.n_eff_info&&x.n_eff_low==y.n_eff_low&&x.n_div_fail==y.n_div_fail);
            assert(x.conflict_mass==y.conflict_mass&&x.verdict==y.verdict&&x.canonical_digest==y.canonical_digest);
            assert(x.fused_opinion.belief==y.fused_opinion.belief&&x.fused_opinion.disbelief==y.fused_opinion.disbelief);
            assert(x.fused_opinion.uncertainty==y.fused_opinion.uncertainty&&x.fused_opinion.base_rate==y.fused_opinion.base_rate);
        }
    }
    assert(encode(output).bytes==bytes.bytes); // exact canonical bytes, including every nondefault field
    std::vector<uint8_t> preimage;const std::string domain="kargus.local.assessment.v1";preimage.insert(preimage.end(),domain.begin(),domain.end());
    preimage.insert(preimage.end(),input.identity.context.boot.begin(),input.identity.context.boot.end());
    preimage.insert(preimage.end(),input.identity.signer.begin(),input.identity.signer.end());
    for(const auto x:std::array<uint64_t,2>{7,9})for(unsigned i=0;i<8;++i)preimage.push_back(static_cast<uint8_t>(x>>(8*i)));
    preimage.insert(preimage.end(),input.identity.payload.begin(),input.identity.payload.end());preimage.insert(preimage.end(),input.identity.context.model.begin(),input.identity.context.model.end());
    const auto assessment=hash(preimage);assert(Codec::assessment_id(input.identity)==assessment);
    preimage.clear();const std::string result_domain="kargus.local.assessment.result.v1";preimage.insert(preimage.end(),result_domain.begin(),result_domain.end());
    preimage.insert(preimage.end(),assessment.begin(),assessment.end());const std::string rule="rule-0";
    for(unsigned i=0;i<4;++i){preimage.push_back(static_cast<uint8_t>(rule.size()>>(8*i)));}
    preimage.insert(preimage.end(),rule.begin(),rule.end());
    assert(Codec::result_id(input.identity,rule)==hash(preimage));
    assert(Codec::result_id(input.identity,"rule-0")!=Codec::result_id(input.identity,"rule-1")); // colliding display IDs remain distinct
    for(const auto kind:std::array<Codec::Kind,2>{Codec::Kind::NoRule,Codec::Kind::LifecycleState}){
        auto empty=input;empty.results.clear();empty.kind=kind;auto b=encode(empty);Codec::Value restored;
        assert(Codec::read(empty.identity,limits(),b.bytes.size(),get,&b,restored,digest)==Status::Ok&&restored.kind==kind&&restored.results.empty());
    }
}
void refusals_preserve_existing_output(){
    const auto input=value();const auto original=encode(input);auto output=value();output.results[0].proposal_id="sentinel";const auto before_output=encode(output).bytes;
    Digest expected_digest{};expected_digest[0]=99;const auto kept_digest=expected_digest;
    const auto read=[&](Buffer& b,const Codec::Limits& l,uint64_t size,const Codec::Identity& expected){
        const auto result=Codec::read(expected,l,size,get,&b,output,expected_digest);
        assert(encode(output).bytes==before_output&&expected_digest==kept_digest);return result;
    };
    for(size_t cut=0;cut<original.bytes.size();++cut){auto b=original;b.fail_at=cut;
        assert(read(b,limits(),b.bytes.size(),input.identity)!=Status::Ok);}
    auto b=original;b.bytes.back()^=1;assert(read(b,limits(),b.bytes.size(),input.identity)==Status::Corrupt);
    b=original;auto wrong=input.identity;wrong.context.model[0]^=1;
    assert(read(b,limits(),b.bytes.size(),wrong)==Status::IdentityMismatch);
    b=original;b.bytes[16]=2;auto checksum=hash(std::span<const uint8_t>(b.bytes).first(b.bytes.size()-32));std::copy(checksum.begin(),checksum.end(),b.bytes.end()-32);
    assert(read(b,limits(),b.bytes.size(),input.identity)==Status::Corrupt);
    const auto rehash=[](Buffer& bytes){const auto d=hash(std::span<const uint8_t>(bytes.bytes).first(bytes.bytes.size()-32));std::copy(d.begin(),d.end(),bytes.bytes.end()-32);};
    b=original;b.bytes[373]=2;rehash(b); // independently malformed boolean, valid outer checksum
    assert(read(b,limits(),b.bytes.size(),input.identity)==Status::Corrupt);
    b=original;std::fill_n(b.bytes.begin()+374,4,255);rehash(b); // oversized entity length
    assert(read(b,limits(),b.bytes.size(),input.identity)==Status::Corrupt);

    b=original;auto tight=limits();tight.rules=1;assert(read(b,tight,b.bytes.size(),input.identity)==Status::ResourceLimit);
    b=original;tight=limits();tight.evidence_ids=1;assert(read(b,tight,b.bytes.size(),input.identity)==Status::ResourceLimit);
    b=original;tight=limits();tight.string_bytes=3;assert(read(b,tight,b.bytes.size(),input.identity)==Status::ResourceLimit);
    b=original;b.throw_callback=true;assert(read(b,limits(),b.bytes.size(),input.identity)==Status::IoError);
    {Buffer failed;failed.throw_callback=true;Digest d=kept_digest;
     assert(Codec::write(input,limits(),put,&failed,d)==Status::IoError&&d==kept_digest);}

    for(size_t cut=0;cut<original.bytes.size();++cut){Buffer failed;failed.fail_at=cut;Digest d=kept_digest;
        assert(Codec::write(input,limits(),put,&failed,d)==Status::IoError&&d==kept_digest);}
    auto invalid=input;invalid.results[1].rule_id=invalid.results[0].rule_id;uint64_t size=123;
    assert(Codec::encoded_size(invalid,limits(),size)==Status::Invalid&&size==0);
    invalid=input;invalid.results[0].estimated_security_benefit=std::numeric_limits<double>::quiet_NaN();assert(Codec::encoded_size(invalid,limits(),size)==Status::Invalid);
    invalid=input;invalid.input.graph_admission_cut=19;assert(Codec::encoded_size(invalid,limits(),size)==Status::Invalid);
    tight=limits();tight.encoded_bytes=32;Buffer failed;Digest d{};
    assert(Codec::write(input,tight,put,&failed,d)==Status::ResourceLimit&&failed.bytes.empty());
}
}
int main(){complete_round_trip_and_independent_identity();refusals_preserve_existing_output();std::cout<<"assessment record codec: PASS\n";}
