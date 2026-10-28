// O16: shared literal body; combined public C++ decode/verification API only.
#ifdef NDEBUG
#error "O16 assertions must remain enabled"
#endif
#include "kargus/assess/proto_decoder.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cassert>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>
using Bytes=std::vector<uint8_t>;
using Fields=std::map<std::string,std::string>;
using kargus::assess::ProtoDecoder;
Bytes hex(const std::string& text) {
    assert(text.size()%2==0 && text.size()<8192);Bytes out;
    const auto digit=[](char c)->uint8_t {assert((c>='0'&&c<='9')||(c>='a'&&c<='f'));return static_cast<uint8_t>(c<='9'?c-'0':c-'a'+10);};
    for(size_t i=0;i<text.size();i+=2)out.push_back(static_cast<uint8_t>((digit(text[i])<<4)|digit(text[i+1])));
    return out;
}
std::string sha(const Bytes& data) {
    std::array<unsigned char,32> digest{};unsigned int size=0;
    assert(EVP_Digest(data.data(),data.size(),digest.data(),&size,EVP_sha256(),nullptr)==1 && size==32);
    constexpr char digits[]="0123456789abcdef";std::string out;
    for(auto b:digest){out.push_back(digits[b>>4]);out.push_back(digits[b&15]);}return out;
}
void positive(const Fields& f,const ProtoDecoder::TrustedEvidenceKeys& keys,const std::string& label) {
    auto body=hex(f.at("body"));const auto before=body;
    const auto result=ProtoDecoder::parse_and_verify_evidence_object(body.data(),body.size(),keys);
    assert(result.has_value() && body==before);const auto& evidence=result->get();
    assert(evidence.payload_type=="application/vnd.kargus.observation.v1+proto" && evidence.raw_payload==hex(f.at("payload")));
    assert(evidence.signatures.size()==1 && evidence.signatures[0].key_id=="51f1365add907c3dcaead8fae90cfe55" && evidence.signatures[0].sig==hex(f.at("signature")));
    assert(evidence.exec_payload && !evidence.connect_payload && !evidence.file_payload && !evidence.lifecycle_payload);
    const auto& x=*evidence.exec_payload;
    assert(x.event_id=="o16-fixed-exec" && x.kernel_sequence==42 && x.syscall_type==1);
    assert(x.host_boot_uuid=="11111111-2222-3333-4444-555555555555" && x.cgroup_uuid=="42" && x.birth_time_ns==50 && x.host_pid==7 && x.mnt_ns_id==9);
    assert(x.binary_path=="/usr/bin/true" && x.comm=="true" && x.argv==std::vector<std::string>{"true"});
    assert(x.uid==1000 && x.gid==1000 && x.exec_flags==1 && x.parent_pid==3 && !x.traversal_uncertainty && !x.has_parent_anchor && x.sha256_digest==Bytes(32,0xba));
    assert(x.event_time_ns==100 && x.observed_time_ns==110 && x.receive_time_ns==120 && x.process_time_ns==125 && x.validity_time_ns==200 && x.clock_dispersion_ns==5);
    const auto pae=hex(f.at("pae"));const std::string prefix="DSSEv1 43 application/vnd.kargus.observation.v1+proto 152 ";
    Bytes manual(prefix.begin(),prefix.end());manual.insert(manual.end(),evidence.raw_payload.begin(),evidence.raw_payload.end());assert(manual==pae);
    std::cout<<"O16_CASE {\"language\":\"cpp\",\"case\":\""<<label<<"\",\"result\":\"accepted_combined_inner_exact\",\"body_sha256\":\""<<sha(body)<<"\"}\n";
}
int main() {
    // Disable configuration loading: no caller config/engine/provider overrides.
    assert(OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG,nullptr)==1);
    std::ifstream in(O16_VECTOR_PATH,std::ios::binary);assert(in.good());std::array<char,4097> buf{};in.read(buf.data(),static_cast<std::streamsize>(buf.size()));const auto n=in.gcount();assert(n>0 && n<4096 && in.eof());
    const std::string text(buf.data(),static_cast<size_t>(n));assert(sha(Bytes(text.begin(),text.end()))=="c0aa364016aeef98e1c2f02193c2d601d87e524e90ef09b10ba6c5a048bc7af0");
    Fields f;std::istringstream lines(text);std::string line;
    while(std::getline(lines,line)){if(line.empty()||line[0]=='#')continue;const auto p=line.find('=');assert(p!=std::string::npos);assert(f.emplace(line.substr(0,p),line.substr(p+1)).second);}
    const auto public_bytes=hex(f.at("public_key"));assert(public_bytes.size()==32);std::array<uint8_t,32> key{};std::copy(public_bytes.begin(),public_bytes.end(),key.begin());
    const ProtoDecoder::TrustedEvidenceKeys keys{{f.at("key_id"),key}};
    positive(f,keys,"positive");
    const std::array<std::pair<std::string,std::string>,6> suffixes{{{"bad_tag","80"},{"bad_length","2280"},{"short_length","220200"},{"short_i64","2100000000000000"},{"short_i32","25000000"},{"bad_wire","26"}}};
    for(const auto& [name,expected]:suffixes){assert(f.at(name)==expected);auto input=hex(f.at("body"));const auto suffix=hex(expected);input.insert(input.end(),suffix.begin(),suffix.end());assert(input.size()<4096);const auto before=input;
        const auto result=ProtoDecoder::parse_and_verify_evidence_object(input.data(),input.size(),keys);assert(!result.has_value() && input==before);
        std::cout<<"O16_CASE {\"language\":\"cpp\",\"case\":\""<<name<<"\",\"result\":\"combined_nullopt\",\"input_sha256\":\""<<sha(input)<<"\"}\n";
        positive(f,keys,"positive_after_"+name);
    }
}
