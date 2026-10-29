// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
#include "kargus/assess/local_v2_replay.hpp"
#include "blake3.h"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
namespace kargus::assess {
namespace {
constexpr std::array<uint8_t,8> magic{'K','A','R','G','R','P','0','2'};
uint64_t get64(const uint8_t*p){uint64_t value=0;for(size_t i=0;i<8;i++)value|=uint64_t(p[i])<<(i*8);return value;}
void put64(uint8_t*p,uint64_t value){for(size_t i=0;i<8;i++)p[i]=static_cast<uint8_t>(value>>(i*8));}
std::array<uint8_t,32> hash(const uint8_t*p,size_t n){std::array<uint8_t,32>d{};blake3_hasher h;blake3_hasher_init(&h);blake3_hasher_update(&h,p,n);blake3_hasher_finalize(&h,d.data(),d.size());return d;}
bool zero(const uint8_t*p,size_t n){return std::all_of(p,p+n,[](uint8_t b){return b==0;});}
bool valid_boot(std::string_view boot){if(boot.size()!=36||boot=="00000000-0000-0000-0000-000000000000")return false;for(size_t i=0;i<boot.size();i++){if(i==8||i==13||i==18||i==23){if(boot[i]!='-')return false;}else if(!((boot[i]>='0'&&boot[i]<='9')||(boot[i]>='a'&&boot[i]<='f')))return false;}return true;}
bool checked(const uint8_t*p){const auto d=hash(p,96);return std::equal(d.begin(),d.end(),p+96);}
void seal(uint8_t*p){const auto d=hash(p,96);std::copy(d.begin(),d.end(),p+96);}
}
LocalV2Replay::~LocalV2Replay(){if(mapping_)::munmap(mapping_,mapping_bytes);if(fd_>=0)::close(fd_);}
uint8_t* LocalV2Replay::record(size_t domain,size_t position)const{return mapping_+header_bytes+(domain*recent+position)*record_bytes;}
bool LocalV2Replay::open(const std::string& path,const std::string& boot,uint64_t now,std::string& error){
 auto fail=[&](const char*reason){error=reason;ready_=false;return false;};
 if(fd_>=0||!valid_boot(boot)||now==0)return fail("INVALID_INPUT");
 const auto slash=path.find_last_of('/');if(slash==std::string::npos||slash+1==path.size())return fail("INVALID_INPUT");
 const auto parent=slash==0?std::string("/"):path.substr(0,slash),name=path.substr(slash+1);if(name=="."||name=="..")return fail("INVALID_INPUT");
 const int directory=::open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(directory<0)return fail("DEPENDENCY_UNAVAILABLE");
 struct stat st{};if(::fstat(directory,&st)||st.st_uid!=::geteuid()||(st.st_mode&0022)){::close(directory);return fail("UNAUTHORIZED");}
 bool created=false;fd_=::openat(directory,name.c_str(),O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
 if(fd_>=0)created=true;else if(errno==EEXIST)fd_=::openat(directory,name.c_str(),O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
 if(fd_<0){::close(directory);return fail("DEPENDENCY_UNAVAILABLE");}
 if(::fstat(fd_,&st)||!S_ISREG(st.st_mode)||st.st_uid!=::geteuid()||(st.st_mode&07777)!=0600||st.st_nlink!=1||::flock(fd_,LOCK_EX|LOCK_NB)){::close(directory);return fail("UNAUTHORIZED");}
 if((created&&::ftruncate(fd_,mapping_bytes))||(!created&&st.st_size!=static_cast<off_t>(mapping_bytes))){::close(directory);return fail("INVALID_INPUT");}
 void*m=::mmap(nullptr,mapping_bytes,PROT_READ|PROT_WRITE,MAP_SHARED,fd_,0);if(m==MAP_FAILED){::close(directory);return fail("DEPENDENCY_UNAVAILABLE");}mapping_=static_cast<uint8_t*>(m);
 if(!created){
  if(!std::equal(magic.begin(),magic.end(),mapping_)||get64(mapping_+8)!=domains||!valid_boot(std::string_view(reinterpret_cast<char*>(mapping_+16),36))||(get64(mapping_+52)>1)||!zero(mapping_+60,36)||!checked(mapping_)){::close(directory);return fail("INVALID_INPUT");}
  // Verify all retained slots, even for another boot. Corruption is never an
  // empty-window migration. New boot reset follows only complete validation.
  for(size_t d=0;d<domains;d++)for(size_t i=0;i<recent;i++){
   const auto*p=record(d,i);if(zero(p,record_bytes))continue;
   const uint64_t generation=get64(p)>>1;
   if(!checked(p)||generation==0||generation%recent!=i||!get64(p+8)||!get64(p+16)||!get64(p+24)){::close(directory);return fail("INVALID_INPUT");}
   auto&domain=state_[d];if(domain.used&&!std::equal(domain.signer.begin(),domain.signer.end(),p+64)){::close(directory);return fail("INVALID_INPUT");}
   domain.used=true;std::copy_n(p+64,32,domain.signer.begin());
   if(generation>domain.generation){domain.generation=generation;domain.epoch=get64(p+8);domain.sequence=get64(p+16);}
   last_now_=std::max(last_now_,get64(p+24));
  }
  for(size_t a=0;a<domains;a++)for(size_t b=a+1;b<domains;b++)if(state_[a].used&&state_[b].used&&state_[a].signer==state_[b].signer){::close(directory);return fail("INVALID_INPUT");}
 }
 const bool same_boot=!created&&std::memcmp(mapping_+16,boot.data(),36)==0;
 if(same_boot&&now<last_now_){::close(directory);return fail("DEPENDENCY_UNAVAILABLE");}
 if(created||!same_boot){
  std::memset(mapping_,0,mapping_bytes);std::copy(magic.begin(),magic.end(),mapping_);put64(mapping_+8,domains);std::memcpy(mapping_+16,boot.data(),36);seal(mapping_);state_={};last_now_=0;
  if(::msync(mapping_,mapping_bytes,MS_SYNC)||::fsync(fd_)||(created&&::fsync(directory))){::close(directory);return fail("DEPENDENCY_UNAVAILABLE");}
 }
 ::close(directory);boot_=boot;last_now_=now;ready_=true;
 // The journal preserves admission identities, not the in-memory graph or
 // assessment proof state. Any populated same-boot reopen loses that context,
 // even when every prior transaction committed cleanly.
 if(same_boot&&std::any_of(state_.begin(),state_.end(),[](const Domain& domain){return domain.used;}))mark_history_uncertain();
 return true;
}
std::optional<LocalV2Replay::Status> LocalV2Replay::lookup(
    const Digest& signer, std::string_view boot, uint64_t epoch,
    uint64_t sequence, const Digest& payload, uint64_t now) {
    if (!ready_ || now == 0 || now < last_now_) {
        ready_ = false;
        return Status::Unavailable;
    }
    last_now_ = now;
    if (boot != boot_) return Status::WrongBoot;
    if (epoch == 0 || sequence == 0) return Status::Invalid;
    for (size_t domain = 0; domain < domains; ++domain) {
        const auto& state = state_[domain];
        if (!state.used || state.signer != signer) continue;
        if (epoch > state.epoch || (epoch == state.epoch && sequence > state.sequence)) {
            return std::nullopt;
        }
        for (size_t i = 0; i < recent; ++i) {
            const auto* entry = record(domain, i);
            if (get64(entry) == 0 || get64(entry + 8) != epoch || get64(entry + 16) != sequence) continue;
            if (!std::equal(payload.begin(), payload.end(), entry + 32)) return Status::Conflict;
            return (get64(entry) & 1) ? Status::AlreadyCommitted : Status::Unknown;
        }
        return Status::Replayed;
    }
    return std::nullopt;
}

LocalV2Replay::Preparation LocalV2Replay::prepare(const Digest& signer,std::string_view boot,uint64_t epoch,uint64_t sequence,const Digest& payload,uint64_t now){
 auto result=[](Status status){return Preparation{status,std::nullopt,false};};
 if (const auto prior = lookup(signer, boot, epoch, sequence, payload, now)) return result(*prior);
 size_t domain=domains,unused=domains;
 for(size_t i=0;i<domains;i++){if(state_[i].used&&state_[i].signer==signer){domain=i;break;}if(!state_[i].used&&unused==domains)unused=i;}
 if(domain==domains){if(unused==domains)return result(Status::ResourceLimit);domain=unused;}
 auto&state=state_[domain];
 if(state.generation>=std::numeric_limits<uint64_t>::max()/2-1)return result(Status::ResourceLimit);
 const bool gap=state.used&&epoch==state.epoch&&sequence-state.sequence>1;
 const auto generation=state.generation+1;const size_t position=generation%recent;
 std::array<uint8_t,record_bytes> pending{};put64(pending.data(),generation<<1);put64(pending.data()+8,epoch);put64(pending.data()+16,sequence);put64(pending.data()+24,now);std::copy(payload.begin(),payload.end(),pending.begin()+32);std::copy(signer.begin(),signer.end(),pending.begin()+64);seal(pending.data());
 std::memcpy(record(domain,position),pending.data(),record_bytes);std::atomic_thread_fence(std::memory_order_seq_cst);
 state.used=true;state.signer=signer;state.epoch=epoch;state.sequence=sequence;state.generation=generation;
 Ticket ticket;ticket.domain_=domain;ticket.position_=position;ticket.generation_=generation;
 return {Status::Prepared,ticket,gap};
}
bool LocalV2Replay::commit(const Ticket& ticket){
 if(!ready_||ticket.domain_>=domains||ticket.position_>=recent)return false;
 auto*p=record(ticket.domain_,ticket.position_);if(!checked(p)||get64(p)!=(ticket.generation_<<1))return false;
 std::array<uint8_t,record_bytes> committed{};std::copy_n(p,record_bytes,committed.begin());put64(committed.data(),(ticket.generation_<<1)|1);seal(committed.data());std::memcpy(p,committed.data(),record_bytes);std::atomic_thread_fence(std::memory_order_seq_cst);return true;
}
void LocalV2Replay::mark_history_uncertain(){
 if(!ready_||get64(mapping_+52)==1)return;
 put64(mapping_+52,1);seal(mapping_);std::atomic_thread_fence(std::memory_order_seq_cst);
}
bool LocalV2Replay::history_uncertain()const{return ready_&&get64(mapping_+52)==1;}
size_t LocalV2Replay::pending_count()const{size_t count=0;if(!ready_)return count;for(size_t d=0;d<domains;d++)for(size_t i=0;i<recent;i++){const auto state=get64(record(d,i));if(state&&!(state&1))count++;}return count;}
} // namespace kargus::assess
