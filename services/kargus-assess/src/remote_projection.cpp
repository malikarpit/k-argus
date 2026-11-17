#include "kargus/assess/remote_projection.hpp"
#include <algorithm>
#include <cstring>
#include <fstream>
#include <limits>
#if defined(__linux__)
#include <sys/timex.h>
#endif

namespace kargus::assess {
namespace {
constexpr uint64_t limit=10'000'000'000'000'000'000ULL;
bool valid(uint64_t n){return n>0&&n<limit;}
bool add(uint64_t a,uint64_t b,uint64_t& out){if(b>std::numeric_limits<uint64_t>::max()-a)return false;out=a+b;return true;}
void put(std::span<uint8_t> out,size_t offset,uint64_t value){for(size_t i=0;i<8;++i)out[offset+i]=static_cast<uint8_t>(value>>(i*8));}
uint64_t get(std::span<const uint8_t> in,size_t offset){uint64_t n=0;for(size_t i=0;i<8;++i)n|=static_cast<uint64_t>(in[offset+i])<<(i*8);return n;}
std::string lease_path(const std::string& directory,const std::array<uint8_t,16>& boot) {
    constexpr char hex[]="0123456789abcdef";
    std::string name=directory+"/remote-leases-";
    for(const auto byte:boot){name.push_back(hex[byte>>4]);name.push_back(hex[byte&15]);}
    return name+".archive";
}
[[maybe_unused]] std::optional<uint64_t> clock_ns(clockid_t clock){timespec t{};if(clock_gettime(clock,&t)||t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000)return {};uint64_t n{};if(static_cast<uint64_t>(t.tv_sec)>=limit/1000000000)return {};n=static_cast<uint64_t>(t.tv_sec)*1000000000+static_cast<uint64_t>(t.tv_nsec);return valid(n)?std::optional(n):std::nullopt;}
}
std::optional<RemoteClockSample> RemoteClockSample::capture(){
#if defined(__linux__)
    auto b0=clock_ns(CLOCK_BOOTTIME),m0=clock_ns(CLOCK_MONOTONIC),u0=clock_ns(CLOCK_REALTIME);
    auto mono=clock_ns(CLOCK_MONOTONIC),boot=clock_ns(CLOCK_BOOTTIME),utc=clock_ns(CLOCK_REALTIME);
    timex tx{};const int quality=adjtimex(&tx);
    auto u1=clock_ns(CLOCK_REALTIME),m1=clock_ns(CLOCK_MONOTONIC),b1=clock_ns(CLOCK_BOOTTIME);
    if(!b0||!m0||!u0||!mono||!boot||!utc||!u1||!m1||!b1||quality<0||quality==5||(tx.status&0x40)||tx.maxerror<0||tx.esterror<0)return {};
    uint64_t error{},uncertainty{};
    if(!add(static_cast<uint64_t>(tx.maxerror),static_cast<uint64_t>(tx.esterror),error)||error>50000)return {};
    uncertainty=error*1000;
    if(*b1<=*b0||*m1<*m0||*u1<*u0||*boot<*b0||*boot>*b1||*mono<*m0||*mono>*m1||*utc<*u0||*utc>*u1)return {};
    const uint64_t span=*b1-*b0;
    uint64_t budget{};if(!add(span,2*uncertainty,budget)||*m1-*m0>span||*u1-*u0>budget||*boot<*mono||span>*mono)return {};
    return RemoteClockSample{*boot,*mono,*utc,uncertainty,span,true};
#else
    return {};
#endif
}
RemoteLeaseStore::RemoteLeaseStore(const std::string& path,const std::array<uint8_t,16>& boot)
    :archive_({path,2*1024*1024,4096,112}),boot_(boot){
    ready_=boot_!=std::array<uint8_t,16>{}&&archive_.status()==EvidenceArchive::Status::kOk;
    if(ready_&&archive_.visit_committed(&RemoteLeaseStore::recover,this)!=EvidenceArchive::Status::kOk)ready_=false;
}
bool RemoteLeaseStore::recover(void* ptr,const EvidenceArchive::RecordView& view){
    auto& self=*static_cast<RemoteLeaseStore*>(ptr);std::array<uint8_t,112> raw{};size_t n{};
    if(self.archive_.read_into(view.reference,raw,n)!=EvidenceArchive::Status::kOk||n!=raw.size()||std::memcmp(raw.data(),"KGRML001",8)||!std::equal(self.boot_.begin(),self.boot_.end(),raw.begin()+8)||raw[104]>1||std::any_of(raw.begin()+105,raw.end(),[](auto b){return b!=0;}))return false;
    Lease lease;std::copy_n(raw.begin()+24,32,lease.work.begin());lease.deadline=get(raw,56);lease.utc_floor=get(raw,64);lease.last_boot=get(raw,72);lease.bound=get(raw,80);lease.expiry=get(raw,88);lease.origin_bound=get(raw,96);lease.invalid=raw[104];
    auto entry=std::find_if(self.leases_.begin(),self.leases_.begin()+self.count_,[&](const auto& l){return l.work==lease.work;});
    if(entry==self.leases_.begin()+self.count_){if(self.count_==self.leases_.size())return false;self.leases_[self.count_++]=lease;}else{
        if((entry->invalid&&!lease.invalid)||lease.deadline!=entry->deadline||lease.expiry!=entry->expiry||lease.origin_bound!=entry->origin_bound||lease.utc_floor<entry->utc_floor||lease.last_boot<entry->last_boot||lease.bound<entry->bound)return false;
        *entry=lease;
    }return true;
}
bool RemoteLeaseStore::persist(const Lease& lease,uint64_t now){
    std::array<uint8_t,112> raw{};std::memcpy(raw.data(),"KGRML001",8);std::copy(boot_.begin(),boot_.end(),raw.begin()+8);std::copy(lease.work.begin(),lease.work.end(),raw.begin()+24);
    put(raw,56,lease.deadline);put(raw,64,lease.utc_floor);put(raw,72,lease.last_boot);put(raw,80,lease.bound);put(raw,88,lease.expiry);put(raw,96,lease.origin_bound);raw[104]=lease.invalid;
    EvidenceArchive::Reservation reservation;EvidenceArchive::ArchiveRef ref;
    if(archive_.prepare(raw,now,reservation)!=EvidenceArchive::Status::kOk||archive_.commit(reservation,ref)!=EvidenceArchive::Status::kOk||archive_.sync_committed()!=EvidenceArchive::Status::kOk){ready_=false;return false;}return true;
}
bool RemoteLeaseStore::check(const std::array<uint8_t,32>& work,const ParsedOriginTimingV2& origin,const std::string& expected_boot,uint64_t validity,const RemoteClockSample& sample){
    if(!ready_||work==std::array<uint8_t,32>{})return false;
    auto entry=std::find_if(leases_.begin(),leases_.begin()+count_,[&](const auto& l){return l.work==work;});
    const bool exists=entry!=leases_.begin()+count_;
    uint64_t ob{},rb{},expiry{};
    const bool shape=origin.origin_boot_uuid==expected_boot&&!expected_boot.empty()&&(origin.origin_clock_domain==1||origin.origin_clock_domain==2)&&origin.clock_quality==1&&origin.clock_uncertainty_ns<=50000000&&valid(origin.sample_origin_ns)&&valid(origin.sample_utc_ns)&&valid(origin.valid_until_utc_ns)&&valid(validity)&&validity>origin.sample_origin_ns&&origin.sample_span_ns<=origin.sample_origin_ns&&add(origin.sample_utc_ns,validity-origin.sample_origin_ns,expiry)&&expiry==origin.valid_until_utc_ns&&add(origin.clock_uncertainty_ns,origin.sample_span_ns,ob)&&sample.synchronized&&sample.uncertainty_ns<=50000000&&valid(sample.utc_ns)&&valid(sample.boottime_ns)&&valid(sample.monotonic_ns)&&sample.boottime_ns>=sample.monotonic_ns&&sample.span_ns<=sample.monotonic_ns&&add(sample.uncertainty_ns,sample.span_ns,rb);
    if(!shape){if(exists&&!entry->invalid){entry->invalid=true;persist(*entry,std::max(entry->last_boot,sample.boottime_ns));}return false;}
    if(exists&&entry->invalid)return false;
    const uint64_t bound=exists?std::max(rb,entry->bound):rb;
    uint64_t total{};const bool remaining=add(ob,bound,total)&&expiry>sample.utc_ns&&expiry-sample.utc_ns>total;
    if(exists){
        if(!remaining||entry->expiry!=expiry||entry->origin_bound!=ob||sample.utc_ns<entry->utc_floor||sample.boottime_ns<entry->last_boot||sample.boottime_ns>=entry->deadline){entry->invalid=true;persist(*entry,std::max(entry->last_boot,sample.boottime_ns));return false;}
        entry->utc_floor=sample.utc_ns;entry->last_boot=sample.boottime_ns;entry->bound=bound;
    }else{
        if(!remaining||count_==leases_.size())return false;
        uint64_t deadline{};if(!add(sample.boottime_ns,expiry-sample.utc_ns-total,deadline)||!valid(deadline))return false;
        entry=&leases_[count_++];*entry={work,deadline,sample.utc_ns,sample.boottime_ns,bound,expiry,ob,false};
    }
    return persist(*entry,sample.boottime_ns);
}
RemoteProjectionOwner::RemoteProjectionOwner(const std::string& directory,const std::array<uint8_t,16>& boot)
    :leases_(lease_path(directory,boot),boot),boot_(boot){}
RemoteProjectionStatus RemoteProjectionOwner::project(std::span<const uint8_t> request,const RemoteEvidenceEnrollment& enrollment,const MeshReceipt& receipt,const RemoteClockSample& sample){
    EvidenceVerificationFailure failure;auto verified=ProtoDecoder::parse_and_verify_mesh_ingress(request,enrollment,failure);
    if(!verified)return RemoteProjectionStatus::Invalid;
    const auto& context=verified->context();const auto& evidence=verified->evidence().get();
    std::array<uint8_t,32> digest{};blake3_hasher hash;blake3_hasher_init(&hash);blake3_hasher_update(&hash,request.data(),request.size());blake3_hasher_finalize(&hash,digest.data(),digest.size());
    if(receipt.receiver_boot_id!=boot_||context.receiver_boot_id!=boot_||receipt.work_identity!=context.work_identity||receipt.request_digest!=digest||receipt.reason!=MeshReceiptReason::None||(receipt.outcome!=MeshReceiptOutcome::Retained&&receipt.outcome!=MeshReceiptOutcome::AlreadyRetained)||!evidence.observation_envelope_v2)return RemoteProjectionStatus::Invalid;
    const auto& timing=evidence.observation_envelope_v2->timing;
    uint64_t validity{},process{},observed{};std::string origin_boot,event_id;
    const auto facts=[&](const auto& event){validity=event.validity_time_ns;process=event.process_time_ns;observed=event.observed_time_ns;origin_boot=event.host_boot_uuid;event_id=event.event_id;};
    if(evidence.exec_payload)facts(*evidence.exec_payload);else if(evidence.connect_payload)facts(*evidence.connect_payload);else if(evidence.file_payload)facts(*evidence.file_payload);else if(evidence.lifecycle_payload)facts(*evidence.lifecycle_payload);else return RemoteProjectionStatus::Invalid;
    if(!leases_.check(context.work_identity,timing,origin_boot,validity,sample))return RemoteProjectionStatus::Ineligible;
    // Structural validation uses the original process time, never receiver BOOTTIME.
    if(process>timing.sample_origin_ns||observed>process)return RemoteProjectionStatus::Invalid;
    for(size_t i=0;i<references_count_;++i)if(references_[i].work==context.work_identity)return RemoteProjectionStatus::Duplicate;
    if(references_count_==references_.size())return RemoteProjectionStatus::ResourceLimit;
    Origin* slot=nullptr;for(auto& candidate:origins_)if(candidate.boot==origin_boot){if(candidate.domain!=timing.origin_clock_domain)return RemoteProjectionStatus::Invalid;slot=&candidate;break;}
    if(!slot)for(auto& candidate:origins_)if(!candidate.graph){candidate.boot=origin_boot;candidate.domain=timing.origin_clock_domain;candidate.graph=std::make_unique<CausalDagEngine>();slot=&candidate;break;}
    if(!slot)return RemoteProjectionStatus::ResourceLimit;
    ExecProjectionStatus status;
    if(evidence.exec_payload)status=project_observed_exec(*slot->graph,*evidence.exec_payload,process);
    else{ExecProjectionReservation reservation;
        if(evidence.connect_payload)status=slot->graph->prepare_observation(*evidence.connect_payload,process,reservation);
        else if(evidence.file_payload)status=slot->graph->prepare_observation(*evidence.file_payload,process,reservation);
        else status=slot->graph->prepare_observation(*evidence.lifecycle_payload,process,evidence.lifecycle_payload->is_exit(),reservation);
        if(status==ExecProjectionStatus::kAdded||status==ExecProjectionStatus::kUpdated)status=slot->graph->commit_observation(reservation);
    }
    if(status==ExecProjectionStatus::kResourceLimit)return RemoteProjectionStatus::ResourceLimit;
    if(status!=ExecProjectionStatus::kAdded&&status!=ExecProjectionStatus::kUpdated&&status!=ExecProjectionStatus::kDuplicate)return RemoteProjectionStatus::Invalid;
    references_[references_count_++]={context.work_identity,digest,boot_,origin_boot,event_id};return RemoteProjectionStatus::Projected;
}
const CausalDagEngine* RemoteProjectionOwner::graph(std::string_view boot)const noexcept{for(const auto& origin:origins_)if(origin.boot==boot)return origin.graph.get();return nullptr;}
bool RemoteProjectionOwner::write_checkpoints(const std::string& directory)const{
    for(size_t i=0;i<origins_.size();++i){if(!origins_[i].graph)continue;
        std::ofstream stream(directory+"/remote-graph-"+std::to_string(i)+".checkpoint",std::ios::binary|std::ios::trunc);if(!stream)return false;
        const auto append=[](void* context,std::span<const uint8_t> bytes){auto& output=*static_cast<std::ofstream*>(context);output.write(reinterpret_cast<const char*>(bytes.data()),static_cast<std::streamsize>(bytes.size()));return bool(output);};
        if(origins_[i].graph->write_checkpoint(append,&stream,16*1024*1024)!=CausalDagEngine::CheckpointStatus::kOk)return false;
        stream.flush();if(!stream)return false;
    }
    std::ofstream refs(directory+"/remote-graph-provenance.txt",std::ios::binary|std::ios::trunc);
    if(!refs)return false;
    refs << "KARGUS_REMOTE_PROJECTION_HISTORY 1\n";
    constexpr char hex[]="0123456789abcdef";
    auto encode=[&](auto bytes){for(auto b:bytes){const auto v=static_cast<uint8_t>(b);refs<<hex[v>>4]<<hex[v&15];}};
    for(size_t i=0;i<references_count_;++i){const auto& ref=references_[i];
        encode(ref.work);refs<<' ';encode(ref.request_digest);refs<<' ';encode(ref.receiver_boot);refs<<' ';
        encode(ref.origin_boot);refs<<' ';encode(ref.event_id);refs<<'\n';
    }
    refs.flush();return bool(refs);
}
}
