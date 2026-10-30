#include "kargus/assess/receiving_journal.hpp"
#include "kargus/assess/receiving_checkpoint.hpp"
#include "blake3.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <limits>
#include <span>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace kargus::assess {
namespace {
using Bytes = std::array<std::uint8_t, 256>;
using RecoveryBytes = std::array<std::uint8_t,512>;
using Format=ReceivingJournal::Format;
constexpr std::array<std::uint8_t, 8> kHeaderMagic{'K','A','R','G','J','0','0','1'};
constexpr std::array<std::uint8_t, 4> kEntryMagic{'K','J','0','1'};
std::size_t record_bytes(Format format){
  return format==Format::kLegacy?ReceivingJournal::kRecordBytes:ReceivingJournal::kRecoveryRecordBytes;
}
std::uint64_t new_instance_domain() {
  static std::atomic<std::uint64_t> next{1};
  auto value=next.load(std::memory_order_relaxed);
  while(value!=std::numeric_limits<std::uint64_t>::max()) {
    if(next.compare_exchange_weak(value,value+1,std::memory_order_relaxed))return value;
  }
  return 0;
}
void put32(std::uint8_t* p,std::uint32_t value) {
  for(std::size_t i=0;i<4;++i)p[i]=static_cast<std::uint8_t>(value>>(8*i));
}
void put64(std::uint8_t* p,std::uint64_t value) {
  for(std::size_t i=0;i<8;++i)p[i]=static_cast<std::uint8_t>(value>>(8*i));
}
std::uint32_t get32(const std::uint8_t* p) {
  std::uint32_t result{};for(std::size_t i=0;i<4;++i)result|=std::uint32_t(p[i])<<(8*i);return result;
}
std::uint64_t get64(const std::uint8_t* p) {
  std::uint64_t result{};for(std::size_t i=0;i<8;++i)result|=std::uint64_t(p[i])<<(8*i);return result;
}
template<typename Container> bool nonzero(const Container& value) {
  return std::any_of(value.begin(),value.end(),[](auto byte){return byte!=0;});
}
ReceivingJournal::Digest digest(std::span<const std::uint8_t> data) {
  ReceivingJournal::Digest result{};blake3_hasher hasher;blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher,data.data(),data.size());
  blake3_hasher_finalize(&hasher,result.data(),result.size());return result;
}
void checksum(std::span<std::uint8_t> bytes) {
  const auto hash=digest(bytes.first(bytes.size()-32));
  std::copy(hash.begin(),hash.end(),bytes.end()-32);
}
bool checksum_valid(std::span<const std::uint8_t> bytes) {
  const auto hash=digest(bytes.first(bytes.size()-32));
  return std::equal(hash.begin(),hash.end(),bytes.end()-32);
}
bool write_bytes(int fd,std::span<const std::uint8_t> bytes,std::uint64_t offset) {
  std::size_t done{};while(done<bytes.size()) {
    const auto count=::pwrite(fd,bytes.data()+done,bytes.size()-done,static_cast<off_t>(offset+done));
    if(count<0 && errno==EINTR)continue;
    if(count<=0)return false;
    done+=static_cast<std::size_t>(count);
  }return true;
}
bool read_bytes(int fd,std::span<std::uint8_t> bytes,std::uint64_t offset) {
  std::size_t done{};while(done<bytes.size()) {
    const auto count=::pread(fd,bytes.data()+done,bytes.size()-done,static_cast<off_t>(offset+done));
    if(count<0 && errno==EINTR)continue;
    if(count<=0)return false;
    done+=static_cast<std::size_t>(count);
  }return true;
}
// Each path component is opened without following a symlink. File ownership,
// exact mode, single-link and exclusive-lock checks follow descriptor binding.
int open_parent(const std::string& path,std::string& leaf) {
  if(path.size()<2 || path.front()!='/' || path.back()=='/')return -1;
  int current=::open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  if(current<0)return -1;
  std::size_t begin=1;
  while(begin<path.size()) {
    const auto slash=path.find('/',begin);
    const auto end=slash==std::string::npos?path.size():slash;
    const auto part=path.substr(begin,end-begin);
    if(part.empty() || part=="." || part=="..") {::close(current);return -1;}
    if(slash==std::string::npos){leaf=part;return current;}
    const int next=::openat(current,part.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    ::close(current);if(next<0)return -1;current=next;begin=slash+1;
  }
  ::close(current);return -1;
}
bool valid_entry(const ReceivingJournal::Entry& entry,Format format,std::uint32_t capacity,std::uint64_t sequence) {
  const auto kind=static_cast<unsigned>(entry.kind), owner=static_cast<unsigned>(entry.owner);
  const bool owner_transition=entry.kind==ReceivingJournal::Kind::kOwnerAcquire ||
      entry.kind==ReceivingJournal::Kind::kOwnerRelease || entry.kind==ReceivingJournal::Kind::kOwnerPinsTransition;
  if(kind<1 || kind>(format==Format::kLegacy?7U:12U) || owner>5 || !entry.transaction || !entry.evidence.absolute_offset ||
      !entry.evidence.generation || !entry.evidence.length || entry.evidence.length>65536 ||
      !entry.producer_epoch || !entry.producer_sequence || !entry.observed_boottime_ns ||
      !nonzero(entry.evidence.digest) || !nonzero(entry.signer) || !nonzero(entry.payload_digest) ||
      entry.revision.reserved!=0)return false;
  if(owner_transition){
    if(entry.owner==ReceivingJournal::Owner::kNone || !nonzero(entry.owner_id))return false;
  }else if(entry.owner!=ReceivingJournal::Owner::kNone || nonzero(entry.owner_id))return false;
  const auto& facts=entry.facts;
  const bool no_result_fragment=entry.result_fragment==ReceivingJournal::Entry::ResultFragment{};
  const bool no_completion=entry.result_completion==ReceivingJournal::Entry::ResultCompletion{};
  const bool no_pin_transition=entry.pin_transition==ReceivingJournal::Entry::PinTransition{};
  if(format==Format::kLegacy)return facts==ReceivingJournal::Entry::AdmissionFacts{}&&no_result_fragment&&no_completion&&no_pin_transition;
  if(!nonzero(facts.policy)||!nonzero(facts.configuration)||!nonzero(facts.model)||!nonzero(facts.public_key)||
     !facts.prepared_boottime_ns||facts.prepared_boottime_ns<entry.observed_boottime_ns)return false;
  const bool no_key_fragment=!facts.key_id_bytes&&!facts.fragment_offset&&!facts.fragment_length&&!nonzero(facts.fragment);
  if(entry.kind==ReceivingJournal::Kind::kOwnerPinsTransition){const auto& pin=entry.pin_transition;
    using Operation=ReceivingJournal::Entry::PinTransition::Operation;
    if(!no_key_fragment||!no_result_fragment||!no_completion||entry.transaction!=sequence||
       !pin.cause_sequence||pin.cause_sequence>=sequence||pin.previous_sequence>=sequence||
       !nonzero(pin.cause_digest)||pin.transition_boottime_ns<facts.prepared_boottime_ns)return false;
    if(pin.operation==Operation::kAcquire)return pin.expected_pins!=std::numeric_limits<std::uint32_t>::max()&&
        pin.resulting_pins==pin.expected_pins+1;
    if(pin.operation==Operation::kRelease||pin.operation==Operation::kReclaim)return pin.expected_pins&&
        pin.resulting_pins==pin.expected_pins-1&&(pin.operation!=Operation::kReclaim||
        (entry.owner==ReceivingJournal::Owner::kRetainedRevision&&entry.revision.generation));
    return false;
  }
  if(!no_pin_transition)return false;
  const auto maximum_bytes=std::uint64_t(capacity?capacity-1:0)*ReceivingJournal::kKeyFragmentBytes;
  if(entry.kind==ReceivingJournal::Kind::kAssessmentResultFragment){const auto& f=entry.result_fragment;
    if(!no_key_fragment||!no_completion||!f.encoded_bytes||f.encoded_bytes>maximum_bytes||
       f.offset>=f.encoded_bytes||f.offset%ReceivingJournal::kKeyFragmentBytes||
       f.length!=std::min<std::uint32_t>(ReceivingJournal::kKeyFragmentBytes,f.encoded_bytes-f.offset))return false;
    return std::all_of(f.bytes.begin()+f.length,f.bytes.end(),[](auto b){return b==0;});
  }
  if(entry.kind==ReceivingJournal::Kind::kAssessmentResultCommitted){const auto& c=entry.result_completion;
    return no_key_fragment&&no_result_fragment&&c.encoded_bytes&&c.encoded_bytes<=maximum_bytes&&
        c.fragments==(std::uint64_t(c.encoded_bytes)+ReceivingJournal::kKeyFragmentBytes-1)/ReceivingJournal::kKeyFragmentBytes&&
        nonzero(c.record_digest)&&nonzero(c.prior_context_digest)&&nonzero(c.next_context_digest)&&
        c.completed_boottime_ns>=facts.prepared_boottime_ns;
  }
  if(!no_result_fragment||!no_completion)return false;
  if(entry.kind!=ReceivingJournal::Kind::kHistoricalKeyFragment)return no_key_fragment;
  if(!facts.key_id_bytes||facts.key_id_bytes>ReceivingJournal::kMaxKeyIdBytes||
     facts.fragment_offset>=facts.key_id_bytes||facts.fragment_offset%ReceivingJournal::kKeyFragmentBytes||
     facts.fragment_length!=std::min<std::uint32_t>(ReceivingJournal::kKeyFragmentBytes,facts.key_id_bytes-facts.fragment_offset))return false;
  return std::all_of(facts.fragment.begin()+facts.fragment_length,facts.fragment.end(),[](auto byte){return byte==0;});
}
RecoveryBytes encode_entry(const ReceivingJournal::Entry& entry,std::uint64_t sequence,Format format) {
  RecoveryBytes bytes{};auto magic=kEntryMagic;magic[3]=format==Format::kLegacy?'1':'2';
  std::copy(magic.begin(),magic.end(),bytes.begin());
  bytes[4]=static_cast<std::uint8_t>(entry.kind);bytes[5]=static_cast<std::uint8_t>(entry.owner);
  put64(bytes.data()+8,sequence);put64(bytes.data()+16,entry.transaction);
  put64(bytes.data()+24,entry.evidence.absolute_offset);put64(bytes.data()+32,entry.evidence.generation);
  put32(bytes.data()+40,entry.evidence.length);put32(bytes.data()+44,entry.revision.slot);
  put64(bytes.data()+48,entry.revision.generation);put64(bytes.data()+56,entry.producer_epoch);
  put64(bytes.data()+64,entry.producer_sequence);put64(bytes.data()+72,entry.observed_boottime_ns);
  std::copy(entry.signer.begin(),entry.signer.end(),bytes.begin()+80);
  std::copy(entry.evidence.digest.begin(),entry.evidence.digest.end(),bytes.begin()+112);
  std::copy(entry.payload_digest.begin(),entry.payload_digest.end(),bytes.begin()+144);
  std::copy(entry.owner_id.begin(),entry.owner_id.end(),bytes.begin()+176);
  if(format==Format::kRecovery){const auto& facts=entry.facts;
    std::copy(facts.policy.begin(),facts.policy.end(),bytes.begin()+208);
    std::copy(facts.configuration.begin(),facts.configuration.end(),bytes.begin()+240);
    std::copy(facts.model.begin(),facts.model.end(),bytes.begin()+272);
    std::copy(facts.public_key.begin(),facts.public_key.end(),bytes.begin()+304);
    put64(bytes.data()+336,facts.prepared_boottime_ns);put32(bytes.data()+344,facts.ingress_uid);
    if(entry.kind==ReceivingJournal::Kind::kAssessmentResultFragment){const auto& f=entry.result_fragment;
      put32(bytes.data()+348,f.encoded_bytes);put32(bytes.data()+352,f.offset);put32(bytes.data()+356,f.length);
      std::copy(f.bytes.begin(),f.bytes.end(),bytes.begin()+360);
    }else if(entry.kind==ReceivingJournal::Kind::kAssessmentResultCommitted){const auto& c=entry.result_completion;
      put32(bytes.data()+348,c.encoded_bytes);put32(bytes.data()+352,c.fragments);
      std::copy(c.prior_context_digest.begin(),c.prior_context_digest.end(),bytes.begin()+356);
      std::copy(c.next_context_digest.begin(),c.next_context_digest.end(),bytes.begin()+388);
      std::copy(c.record_digest.begin(),c.record_digest.end(),bytes.begin()+420);put64(bytes.data()+452,c.completed_boottime_ns);
    }else if(entry.kind==ReceivingJournal::Kind::kOwnerPinsTransition){const auto& pin=entry.pin_transition;
      put32(bytes.data()+348,static_cast<std::uint32_t>(pin.operation));
      put32(bytes.data()+352,pin.expected_pins);put32(bytes.data()+356,pin.resulting_pins);
      put64(bytes.data()+360,pin.cause_sequence);put64(bytes.data()+368,pin.previous_sequence);
      put64(bytes.data()+376,pin.transition_boottime_ns);
      std::copy(pin.cause_digest.begin(),pin.cause_digest.end(),bytes.begin()+384);
    }else{
      put32(bytes.data()+348,facts.key_id_bytes);put32(bytes.data()+352,facts.fragment_offset);put32(bytes.data()+356,facts.fragment_length);
      std::copy(facts.fragment.begin(),facts.fragment.end(),bytes.begin()+360);
    }
  }
  checksum({bytes.data(),record_bytes(format)});return bytes;
}
bool decode_entry(std::span<const std::uint8_t> bytes,std::uint64_t sequence,Format format,std::uint32_t capacity,ReceivingJournal::Entry& entry) {
  auto magic=kEntryMagic;magic[3]=format==Format::kLegacy?'1':'2';
  if(bytes.size()!=record_bytes(format)||!std::equal(magic.begin(),magic.end(),bytes.begin()) || !checksum_valid(bytes) ||
      get64(bytes.data()+8)!=sequence || bytes[6] || bytes[7] ||
      (format==Format::kLegacy&&std::any_of(bytes.begin()+208,bytes.begin()+224,[](auto b){return b!=0;})))return false;
  entry={};entry.kind=static_cast<ReceivingJournal::Kind>(bytes[4]);
  entry.owner=static_cast<ReceivingJournal::Owner>(bytes[5]);entry.transaction=get64(bytes.data()+16);
  entry.evidence.absolute_offset=get64(bytes.data()+24);entry.evidence.generation=get64(bytes.data()+32);
  entry.evidence.length=get32(bytes.data()+40);entry.revision.slot=get32(bytes.data()+44);
  entry.revision.generation=get64(bytes.data()+48);entry.producer_epoch=get64(bytes.data()+56);
  entry.producer_sequence=get64(bytes.data()+64);entry.observed_boottime_ns=get64(bytes.data()+72);
  std::copy_n(bytes.begin()+80,32,entry.signer.begin());
  std::copy_n(bytes.begin()+112,32,entry.evidence.digest.begin());
  std::copy_n(bytes.begin()+144,32,entry.payload_digest.begin());
  std::copy_n(bytes.begin()+176,32,entry.owner_id.begin());
  if(format==Format::kRecovery){auto& facts=entry.facts;
    std::copy_n(bytes.begin()+208,32,facts.policy.begin());std::copy_n(bytes.begin()+240,32,facts.configuration.begin());
    std::copy_n(bytes.begin()+272,32,facts.model.begin());std::copy_n(bytes.begin()+304,32,facts.public_key.begin());
    facts.prepared_boottime_ns=get64(bytes.data()+336);facts.ingress_uid=get32(bytes.data()+344);
    if(entry.kind==ReceivingJournal::Kind::kAssessmentResultFragment){auto& f=entry.result_fragment;
      f.encoded_bytes=get32(bytes.data()+348);f.offset=get32(bytes.data()+352);f.length=get32(bytes.data()+356);
      std::copy_n(bytes.begin()+360,f.bytes.size(),f.bytes.begin());
    }else if(entry.kind==ReceivingJournal::Kind::kAssessmentResultCommitted){auto& c=entry.result_completion;
      c.encoded_bytes=get32(bytes.data()+348);c.fragments=get32(bytes.data()+352);
      std::copy_n(bytes.begin()+356,32,c.prior_context_digest.begin());std::copy_n(bytes.begin()+388,32,c.next_context_digest.begin());
      std::copy_n(bytes.begin()+420,32,c.record_digest.begin());c.completed_boottime_ns=get64(bytes.data()+452);
      if(std::any_of(bytes.begin()+460,bytes.begin()+480,[](auto b){return b!=0;}))return false;
    }else if(entry.kind==ReceivingJournal::Kind::kOwnerPinsTransition){auto& pin=entry.pin_transition;
      pin.operation=static_cast<ReceivingJournal::Entry::PinTransition::Operation>(get32(bytes.data()+348));
      pin.expected_pins=get32(bytes.data()+352);pin.resulting_pins=get32(bytes.data()+356);
      pin.cause_sequence=get64(bytes.data()+360);pin.previous_sequence=get64(bytes.data()+368);
      pin.transition_boottime_ns=get64(bytes.data()+376);
      std::copy_n(bytes.begin()+384,32,pin.cause_digest.begin());
      if(std::any_of(bytes.begin()+416,bytes.begin()+480,[](auto b){return b!=0;}))return false;
    }else{
      facts.key_id_bytes=get32(bytes.data()+348);facts.fragment_offset=get32(bytes.data()+352);facts.fragment_length=get32(bytes.data()+356);
      std::copy_n(bytes.begin()+360,facts.fragment.size(),facts.fragment.begin());
    }
  }
  return valid_entry(entry,format,capacity,sequence);
}
}  // namespace

struct ReceivingJournal::Impl {
  struct Header {
    std::uint64_t generation{}, first{1}, next{1}, pending{}, cut{};
    Digest checkpoint{};
  } header;
  Config config;
  int fd{-1};
  Status open_status{Status::kInvalid}, recovery{Status::kOk};
  std::uint64_t active_token{},next_token{1};
  std::uint64_t instance{new_instance_domain()};
  std::uint32_t reserved{};
  explicit Impl(const Config& input):config(input) {
    if((config.format!=Format::kLegacy&&config.format!=Format::kRecovery)||!instance || !config.record_capacity || !nonzero(config.boot_id) ||
        ceiling()>static_cast<std::uint64_t>(std::numeric_limits<off_t>::max()))return;
    open_status=open();
  }
  ~Impl(){if(fd>=0)::close(fd);}
  std::uint64_t ceiling()const{return 2*kHeaderBytes+std::uint64_t(config.record_capacity)*record_bytes(config.format);}
  std::uint64_t offset(std::uint64_t sequence)const {
    return 2*kHeaderBytes+((sequence-1)%config.record_capacity)*record_bytes(config.format);
  }
  Bytes encode_header(const Header& value)const {
    Bytes bytes{};auto magic=kHeaderMagic;magic[7]=config.format==Format::kLegacy?'1':'2';
    std::copy(magic.begin(),magic.end(),bytes.begin());
    put32(bytes.data()+8,static_cast<std::uint32_t>(config.format));put32(bytes.data()+12,static_cast<std::uint32_t>(record_bytes(config.format)));
    put64(bytes.data()+16,value.generation);std::copy(config.boot_id.begin(),config.boot_id.end(),bytes.begin()+24);
    put64(bytes.data()+40,config.record_capacity);put64(bytes.data()+48,value.first);
    put64(bytes.data()+56,value.next);put64(bytes.data()+64,value.pending);put64(bytes.data()+72,value.cut);
    std::copy(value.checkpoint.begin(),value.checkpoint.end(),bytes.begin()+80);checksum(bytes);return bytes;
  }
  Status decode_header(const Bytes& bytes,Header& value)const {
    auto magic=kHeaderMagic;magic[7]=config.format==Format::kLegacy?'1':'2';
    if(!std::equal(magic.begin(),magic.end(),bytes.begin()) || !checksum_valid(bytes) ||
        get32(bytes.data()+8)!=static_cast<std::uint32_t>(config.format) || get32(bytes.data()+12)!=record_bytes(config.format) ||
        get64(bytes.data()+40)!=config.record_capacity ||
        std::any_of(bytes.begin()+112,bytes.begin()+224,[](auto b){return b!=0;}))return Status::kCorrupt;
    if(!std::equal(config.boot_id.begin(),config.boot_id.end(),bytes.begin()+24))return Status::kWrongBoot;
    value.generation=get64(bytes.data()+16);value.first=get64(bytes.data()+48);
    value.next=get64(bytes.data()+56);value.pending=get64(bytes.data()+64);value.cut=get64(bytes.data()+72);
    std::copy_n(bytes.begin()+80,32,value.checkpoint.begin());
    if(!value.generation || !value.first || value.next<value.first ||
        value.next-value.first>config.record_capacity || value.cut!=value.first-1 ||
        (value.pending && value.pending!=value.next) ||
        (value.cut!=0 && !nonzero(value.checkpoint)))return Status::kCorrupt;
    return Status::kOk;
  }
  bool persist(Header value) {
    if(header.generation==std::numeric_limits<std::uint64_t>::max())return false;
    value.generation=header.generation+1;
    if(!write_bytes(fd,encode_header(value),(value.generation&1U)*kHeaderBytes))return false;
    header=value;return true;
  }
  Status open() {
    std::string leaf;const int parent=open_parent(config.absolute_path,leaf);
    if(parent<0)return Status::kUnauthorized;
    fd=::openat(parent,leaf.c_str(),O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    const bool created=fd>=0;
    if(fd<0 && errno==EEXIST)fd=::openat(parent,leaf.c_str(),O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    ::close(parent);
    if(fd<0)return errno==EACCES || errno==ELOOP?Status::kUnauthorized:Status::kIoError;
    if(created && ::fchmod(fd,0600)!=0)return Status::kIoError;
    struct stat info{};
    if(::fstat(fd,&info)!=0 || !S_ISREG(info.st_mode) || info.st_uid!=::geteuid() ||
        (info.st_mode&07777)!=0600 || info.st_nlink!=1)return Status::kUnauthorized;
    if(::flock(fd,LOCK_EX|LOCK_NB)!=0)
      return errno==EWOULDBLOCK || errno==EAGAIN?Status::kBusy:Status::kIoError;
    if(created) {
      if(::ftruncate(fd,static_cast<off_t>(ceiling()))!=0 || !persist(header) || !persist(header))return Status::kIoError;
      return Status::kOk;
    }
    if(info.st_size!=static_cast<off_t>(ceiling()))return Status::kCorrupt;
    Bytes first_bytes{},second_bytes{};Header first,second;
    if(!read_bytes(fd,first_bytes,0) || !read_bytes(fd,second_bytes,kHeaderBytes))return Status::kCorrupt;
    const auto first_status=decode_header(first_bytes,first), second_status=decode_header(second_bytes,second);
    if(first_status!=Status::kOk)return first_status;
    if(second_status!=Status::kOk)return second_status;
    const auto gap=first.generation>second.generation?first.generation-second.generation:second.generation-first.generation;
    if(gap!=1)return Status::kCorrupt;
    header=first.generation>second.generation?first:second;
    for(auto seq=header.first;seq<header.next;++seq) {
      RecoveryBytes bytes{};Entry entry;const auto body=std::span<std::uint8_t>(bytes.data(),record_bytes(config.format));
      if(!read_bytes(fd,body,offset(seq)) || !decode_entry(body,seq,config.format,config.record_capacity,entry))return Status::kCorrupt;
    }
    if(header.pending)recovery=Status::kUnknown;
    return Status::kOk;
  }
};

ReceivingJournal::ReceivingJournal(const Config& config):impl_(std::make_unique<Impl>(config)){}
ReceivingJournal::~ReceivingJournal()=default;
ReceivingJournal::Status ReceivingJournal::status()const noexcept{return impl_->open_status;}
ReceivingJournal::Format ReceivingJournal::format()const noexcept{return impl_->config.format;}
ReceivingJournal::Status ReceivingJournal::recovery_status()const noexcept{return impl_->recovery;}
ReceivingJournal::Status ReceivingJournal::reserve(std::uint32_t records,Reservation& out)noexcept {
  out={};auto& state=*impl_;
  if(state.open_status!=Status::kOk)return state.open_status;
  if(state.recovery!=Status::kOk || state.header.pending)return Status::kUnknown;
  if(state.active_token)return Status::kBusy;
  if(!records)return Status::kInvalid;
  if(records>state.config.record_capacity-(state.header.next-state.header.first) ||
      records>std::numeric_limits<std::uint64_t>::max()-state.header.next || !state.next_token)
    return Status::kResourceLimit;
  state.active_token=state.next_token++;state.reserved=records;
  out={state.active_token,state.instance};return Status::kOk;
}
ReceivingJournal::Status ReceivingJournal::append(Reservation reservation,const Entry& entry,
    std::uint64_t& committed_sequence)noexcept {
  committed_sequence=0;auto& state=*impl_;
  if(state.open_status!=Status::kOk)return state.open_status;
  if(state.recovery!=Status::kOk || state.header.pending)return Status::kUnknown;
  if(!reservation.token || reservation.instance!=state.instance ||
      reservation.token!=state.active_token || !state.reserved || !valid_entry(entry,state.config.format,state.config.record_capacity,state.header.next))return Status::kInvalid;
  auto pending=state.header;pending.pending=pending.next;
  // Publish intent before the record write; an interrupted/torn write stays
  // visibly pending instead of being reinterpreted as a successful transition.
  const auto encoded=encode_entry(entry,pending.next,state.config.format);
  if(!state.persist(pending) || !write_bytes(state.fd,{encoded.data(),record_bytes(state.config.format)},state.offset(pending.next))) {
    state.recovery=Status::kUnknown;return Status::kUnknown;
  }
  auto committed=state.header;committed.pending=0;++committed.next;
  if(!state.persist(committed)){state.recovery=Status::kUnknown;return Status::kUnknown;}
  committed_sequence=pending.next;
  if(--state.reserved==0)state.active_token=0;
  return Status::kOk;
}
ReceivingJournal::Status ReceivingJournal::cancel(Reservation reservation)noexcept {
  auto& state=*impl_;
  if(!reservation.token || reservation.instance!=state.instance || reservation.token!=state.active_token)return Status::kInvalid;
  state.active_token=0;state.reserved=0;
  return state.recovery==Status::kOk?Status::kOk:Status::kUnknown;
}
ReceivingJournal::Status ReceivingJournal::read(std::uint64_t sequence,Entry& out)const noexcept {
  out={};const auto& state=*impl_;
  if(state.open_status!=Status::kOk)return state.open_status;
  if(sequence<state.header.first || sequence>=state.header.next)return Status::kStaleReference;
  RecoveryBytes bytes{};Entry parsed;const auto body=std::span<std::uint8_t>(bytes.data(),record_bytes(state.config.format));
  if(!read_bytes(state.fd,body,state.offset(sequence)) || !decode_entry(body,sequence,state.config.format,state.config.record_capacity,parsed))return Status::kCorrupt;
  out=parsed;return Status::kOk;
}
ReceivingJournal::Status ReceivingJournal::compact(std::uint64_t cut,const Digest& checkpoint,
    CheckpointGuard guard,void* context)noexcept {
  auto& state=*impl_;
  if(state.open_status!=Status::kOk)return state.open_status;
  if(state.recovery!=Status::kOk || state.header.pending)return Status::kUnknown;
  if(state.active_token)return Status::kBusy;
  if(cut<state.header.cut || cut>=state.header.next || !nonzero(checkpoint))return Status::kInvalid;
  if(!guard || !guard(context,cut,checkpoint))return Status::kUnknown;
  auto next=state.header;next.first=cut+1;next.cut=cut;next.checkpoint=checkpoint;
  if(!state.persist(next)){state.recovery=Status::kUnknown;return Status::kUnknown;}
  return Status::kOk;
}
std::uint64_t ReceivingJournal::first_sequence()const noexcept{return impl_->header.first;}
std::uint64_t ReceivingJournal::next_sequence()const noexcept{return impl_->header.next;}
std::uint64_t ReceivingJournal::checkpoint_cut()const noexcept{return impl_->header.cut;}
ReceivingJournal::Digest ReceivingJournal::checkpoint_digest()const noexcept{return impl_->header.checkpoint;}
std::uint64_t ReceivingJournal::file_byte_ceiling()const noexcept{return impl_->ceiling();}
std::size_t ReceivingJournal::resident_metadata_bytes()const noexcept {
  return sizeof(*this)+sizeof(Impl)+impl_->config.absolute_path.capacity()+1;
}

struct ReceivingCheckpoint::Impl {
  static constexpr std::array<std::uint8_t,8> magic{'K','A','R','G','C','0','0','1'};
  Config config;
  std::array<int,2> files{-1,-1};
  // Independent ownership for copying a protected old slot into a new slot.
  // Keep the existing total64KiB scratch ceiling; these are cold I/O buffers.
  mutable std::array<std::uint8_t,32768> read_scratch{};
  std::array<std::uint8_t,32768> write_scratch{};
  mutable bool read_active{};
  bool write_active{};
  std::size_t write_slot{};
  struct Activity {
    bool& active;
    explicit Activity(bool& value):active(value){active=true;}
    ~Activity(){active=false;}
    Activity(const Activity&)=delete;
    Activity& operator=(const Activity&)=delete;
  };
  Status open_status{Status::kInvalid};
  explicit Impl(const Config& input):config(input) {
    if(!config.payload_capacity || !nonzero(config.boot_id) ||
        config.payload_capacity>static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())-256)return;
    open_status=open();
  }
  ~Impl(){for(const int fd:files)if(fd>=0)::close(fd);}
  Bytes header(const Descriptor& descriptor,std::uint32_t phase,const Digest& payload_hash)const {
    Bytes bytes{};std::copy(magic.begin(),magic.end(),bytes.begin());
    put32(bytes.data()+8,1);put32(bytes.data()+12,phase);put64(bytes.data()+16,descriptor.generation);
    std::copy(config.boot_id.begin(),config.boot_id.end(),bytes.begin()+24);
    put64(bytes.data()+40,descriptor.journal_cut);put64(bytes.data()+48,descriptor.payload_bytes);
    std::copy(payload_hash.begin(),payload_hash.end(),bytes.begin()+56);
    put64(bytes.data()+88,config.payload_capacity);checksum(bytes);return bytes;
  }
  Status read_header(std::size_t slot,Descriptor& descriptor,std::uint32_t& phase,Digest& body_hash)const {
    Bytes bytes{};
    if(!read_bytes(files[slot],bytes,0) || !checksum_valid(bytes) ||
        !std::equal(magic.begin(),magic.end(),bytes.begin()) || get32(bytes.data()+8)!=1 ||
        get64(bytes.data()+88)!=config.payload_capacity ||
        std::any_of(bytes.begin()+96,bytes.begin()+224,[](auto b){return b!=0;}))return Status::kCorrupt;
    if(!std::equal(config.boot_id.begin(),config.boot_id.end(),bytes.begin()+24))return Status::kWrongBoot;
    descriptor={};phase=get32(bytes.data()+12);descriptor.generation=get64(bytes.data()+16);
    descriptor.journal_cut=get64(bytes.data()+40);descriptor.payload_bytes=get64(bytes.data()+48);
    std::copy_n(bytes.begin()+56,32,body_hash.begin());std::copy_n(bytes.begin()+224,32,descriptor.digest.begin());
    if(phase>2 || descriptor.payload_bytes>config.payload_capacity ||
        (phase==0 && (descriptor.generation || descriptor.journal_cut || descriptor.payload_bytes || nonzero(body_hash))) ||
        (phase!=0 && (!descriptor.generation || !descriptor.payload_bytes || (descriptor.generation&1U)!=slot)) ||
        (phase==1 && nonzero(body_hash)) || (phase==2 && !nonzero(body_hash)))return Status::kCorrupt;
    return Status::kOk;
  }
  Status open() {
    for(std::size_t i=0;i<files.size();++i) {
      std::string leaf;const auto path=config.absolute_path_prefix+"."+std::to_string(i);
      const int parent=open_parent(path,leaf);if(parent<0)return Status::kUnauthorized;
      files[i]=::openat(parent,leaf.c_str(),O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
      const bool created=files[i]>=0;
      if(files[i]<0 && errno==EEXIST)files[i]=::openat(parent,leaf.c_str(),O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
      ::close(parent);if(files[i]<0)return Status::kUnauthorized;
      if(created && ::fchmod(files[i],0600)!=0)return Status::kIoError;
      struct stat info{};
      if(::fstat(files[i],&info)!=0 || !S_ISREG(info.st_mode) || info.st_uid!=::geteuid() ||
          info.st_nlink!=1 || (info.st_mode&07777)!=0600)return Status::kUnauthorized;
      if(::flock(files[i],LOCK_EX|LOCK_NB)!=0)
        return errno==EWOULDBLOCK || errno==EAGAIN?Status::kBusy:Status::kIoError;
      const auto size=static_cast<off_t>(256+config.payload_capacity);
      if(created) {
        if(::ftruncate(files[i],size)!=0 || !write_bytes(files[i],header({},0,{}),0))return Status::kIoError;
      } else if(info.st_size!=size)return Status::kCorrupt;
    }
    return Status::kOk;
  }
  bool transfer(bool writing,std::size_t slot,std::span<std::uint8_t> bytes,std::uint64_t at)const {
    std::size_t done{};
    while(done<bytes.size()) {
      const auto offset=static_cast<off_t>(256+at+done);
      const auto count=writing?::pwrite(files[slot],bytes.data()+done,bytes.size()-done,offset)
                              : ::pread(files[slot],bytes.data()+done,bytes.size()-done,offset);
      if(count<0 && errno==EINTR)continue;
      if(count<=0)return false;
      done+=static_cast<std::size_t>(count);
    }return true;
  }
  struct Stream {
    Impl* self{};std::size_t slot{};std::uint64_t expected{},position{};
    std::uint64_t transferred{};
    std::size_t buffer_size{},buffer_at{};
    blake3_hasher hasher{};bool failed{};
  };
  static bool flush_stream(Stream& stream) {
    if(!stream.buffer_size)return true;
    if(!stream.self->transfer(true,stream.slot,
        std::span<std::uint8_t>(stream.self->write_scratch.data(),stream.buffer_size),stream.transferred)) {
      stream.failed=true;return false;
    }
    stream.transferred+=stream.buffer_size;stream.buffer_size=0;return true;
  }
  static bool write_stream(void* raw,std::span<const std::uint8_t> bytes) {
    auto& stream=*static_cast<Stream*>(raw);
    if(stream.failed || bytes.size()>stream.expected-stream.position){stream.failed=true;return false;}
    std::size_t done{};
    while(done<bytes.size()) {
      const auto count=std::min(bytes.size()-done,stream.self->write_scratch.size()-stream.buffer_size);
      std::copy_n(bytes.begin()+static_cast<std::ptrdiff_t>(done),count,
          stream.self->write_scratch.begin()+static_cast<std::ptrdiff_t>(stream.buffer_size));
      done+=count;stream.buffer_size+=count;
      if(stream.buffer_size==stream.self->write_scratch.size() && !flush_stream(stream))return false;
    }
    blake3_hasher_update(&stream.hasher,bytes.data(),bytes.size());stream.position+=bytes.size();return true;
  }
  static bool read_stream(void* raw,std::span<std::uint8_t> bytes) {
    auto& stream=*static_cast<Stream*>(raw);
    if(stream.failed || bytes.size()>stream.expected-stream.position){stream.failed=true;return false;}
    std::size_t done{};
    while(done<bytes.size()) {
      if(stream.buffer_at==stream.buffer_size) {
        stream.buffer_size=static_cast<std::size_t>(std::min<std::uint64_t>(
            stream.self->read_scratch.size(),stream.expected-stream.position));
        stream.buffer_at=0;
        if(!stream.self->transfer(false,stream.slot,
            std::span<std::uint8_t>(stream.self->read_scratch.data(),stream.buffer_size),stream.position)) {
          stream.failed=true;return false;
        }
      }
      const auto count=std::min(bytes.size()-done,stream.buffer_size-stream.buffer_at);
      std::copy_n(stream.self->read_scratch.begin()+static_cast<std::ptrdiff_t>(stream.buffer_at),count,
          bytes.begin()+static_cast<std::ptrdiff_t>(done));
      stream.buffer_at+=count;done+=count;stream.position+=count;
    }return true;
  }
  Status validate(const Descriptor& expected)const {
    if(open_status!=Status::kOk)return open_status;
    if(read_active)return Status::kBusy;
    if(!expected.generation || !expected.payload_bytes || expected.payload_bytes>config.payload_capacity)
      return Status::kInvalid;
    const auto slot=static_cast<std::size_t>(expected.generation&1U);
    Descriptor actual;Digest body_hash;std::uint32_t phase{};
    const auto result=read_header(slot,actual,phase,body_hash);if(result!=Status::kOk)return result;
    if(phase!=2 || actual!=expected)return Status::kStaleReference;
    blake3_hasher hasher;blake3_hasher_init(&hasher);std::uint64_t position{};
    while(position<expected.payload_bytes) {
      const auto count=static_cast<std::size_t>(std::min<std::uint64_t>(read_scratch.size(),expected.payload_bytes-position));
      if(!transfer(false,slot,std::span<std::uint8_t>(read_scratch.data(),count),position))return Status::kCorrupt;
      blake3_hasher_update(&hasher,read_scratch.data(),count);position+=count;
    }
    Digest actual_hash{};blake3_hasher_finalize(&hasher,actual_hash.data(),actual_hash.size());
    return actual_hash==body_hash?Status::kOk:Status::kCorrupt;
  }
};

ReceivingCheckpoint::ReceivingCheckpoint(const Config& config):impl_(std::make_unique<Impl>(config)){}
ReceivingCheckpoint::~ReceivingCheckpoint()=default;
ReceivingCheckpoint::Status ReceivingCheckpoint::status()const noexcept{return impl_->open_status;}
ReceivingCheckpoint::Status ReceivingCheckpoint::save(std::uint64_t generation,std::uint64_t cut,
    std::uint64_t bytes,Producer producer,void* context,const std::optional<Descriptor>& protected_checkpoint,
    Descriptor& out) {
  out={};auto& state=*impl_;
  if(state.open_status!=Status::kOk)return state.open_status;
  if(state.read_active||state.write_active)return Status::kBusy;
  if(!generation || !bytes || !producer || bytes>state.config.payload_capacity)return Status::kInvalid;
  if(protected_checkpoint) {
    const auto valid=state.validate(*protected_checkpoint);if(valid!=Status::kOk)return valid;
    if(generation<=protected_checkpoint->generation || cut<protected_checkpoint->journal_cut)return Status::kInvalid;
    if((generation&1U)==(protected_checkpoint->generation&1U))return Status::kBusy;
  }
  Descriptor descriptor{generation,cut,bytes,{}};const auto slot=static_cast<std::size_t>(generation&1U);
  Impl::Activity activity(state.write_active);state.write_slot=slot;
  if(!write_bytes(state.files[slot],state.header(descriptor,1,{}),0))return Status::kUnknown;
  Impl::Stream stream;stream.self=&state;stream.slot=slot;stream.expected=bytes;blake3_hasher_init(&stream.hasher);
  bool written=false;try{written=producer(context,&Impl::write_stream,&stream);}catch(...){return Status::kUnknown;}
  if(!written || stream.failed || stream.position!=bytes || !Impl::flush_stream(stream))return Status::kUnknown;
  Digest body_hash{};blake3_hasher_finalize(&stream.hasher,body_hash.data(),body_hash.size());
  const auto committed=state.header(descriptor,2,body_hash);
  if(!write_bytes(state.files[slot],committed,0))return Status::kUnknown;
  std::copy_n(committed.begin()+224,32,descriptor.digest.begin());out=descriptor;return Status::kOk;
}
ReceivingCheckpoint::Status ReceivingCheckpoint::validate(const Descriptor& descriptor)const {
  return impl_->validate(descriptor);
}
ReceivingCheckpoint::Status ReceivingCheckpoint::find(std::uint64_t cut,const Digest& digest_value,
    Descriptor& out)const {
  out={};const auto& state=*impl_;if(state.open_status!=Status::kOk)return state.open_status;
  if(!nonzero(digest_value))return Status::kInvalid;
  Status failure=Status::kStaleReference;
  for(std::size_t i=0;i<2;++i) {
    Descriptor candidate;Digest body;std::uint32_t phase{};
    const auto result=state.read_header(i,candidate,phase,body);
    if(result!=Status::kOk){failure=result;continue;}
    if(phase!=2 || candidate.journal_cut!=cut || candidate.digest!=digest_value)continue;
    const auto valid=state.validate(candidate);if(valid!=Status::kOk)return valid;
    out=candidate;return Status::kOk;
  }return failure;
}
ReceivingCheckpoint::Status ReceivingCheckpoint::restore(const Descriptor& descriptor,
    Consumer consumer,void* context)const {
  if(!consumer)return Status::kInvalid;
  if(impl_->read_active||(impl_->write_active&&impl_->write_slot==(descriptor.generation&1U)))return Status::kBusy;
  const auto valid=impl_->validate(descriptor);if(valid!=Status::kOk)return valid;
  Impl::Activity activity(impl_->read_active);
  Impl::Stream stream;stream.self=impl_.get();stream.slot=static_cast<std::size_t>(descriptor.generation&1U);
  stream.expected=descriptor.payload_bytes;
  bool restored=false;try{restored=consumer(context,&Impl::read_stream,&stream);}catch(...){return Status::kUnknown;}
  return restored && !stream.failed && stream.position==stream.expected?Status::kOk:Status::kUnknown;
}
std::size_t ReceivingCheckpoint::resident_metadata_bytes()const noexcept {
  return sizeof(*this)+sizeof(Impl)+impl_->config.absolute_path_prefix.capacity()+1;
}
std::uint64_t ReceivingCheckpoint::file_byte_ceiling()const noexcept {
  return 2*(256+impl_->config.payload_capacity);
}
}  // namespace kargus::assess
