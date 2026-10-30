#include "kargus/assess/receiving_journal.hpp"
#include "blake3.h"
#include <openssl/evp.h>

#include <cassert>
#include <algorithm>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace kargus::assess;
namespace {
struct TempDir {
  std::string path;
  TempDir() {
    auto name=std::filesystem::canonical(std::filesystem::temp_directory_path()).string()+"/kargus-journal-XXXXXX";
    std::vector<char> bytes(name.begin(),name.end());bytes.push_back(0);
    const auto* result=::mkdtemp(bytes.data());assert(result);path=result;
  }
  ~TempDir(){std::filesystem::remove_all(path);}
  std::string file()const{return path+"/journal";}
};
ReceivingJournal::Config config(const std::string& path, std::uint32_t capacity=8) {
  ReceivingJournal::Config out{path,{},capacity};out.boot_id.fill(7);return out;
}
ReceivingJournal::Entry entry(ReceivingJournal::Kind kind, std::uint64_t seq=1) {
  ReceivingJournal::Entry out;out.kind=kind;out.transaction=seq;
  out.evidence={424,seq,100,{}};out.evidence.digest.fill(8);
  out.revision={3,0,seq+10};out.signer.fill(4);out.producer_epoch=2;
  out.producer_sequence=seq;out.observed_boottime_ns=100+seq;
  out.payload_digest.fill(9);return out;
}
void append(ReceivingJournal& log,const ReceivingJournal::Entry& value,std::uint64_t expected) {
  ReceivingJournal::Reservation reservation;std::uint64_t sequence=99;
  assert(log.reserve(1,reservation)==ReceivingJournal::Status::kOk);
  assert(log.append(reservation,value,sequence)==ReceivingJournal::Status::kOk);
  assert(sequence==expected);
}
bool guard(void* owner,std::uint64_t cut,const ReceivingJournal::Digest& digest)noexcept {
  return *static_cast<bool*>(owner) && cut==2 && digest[0]==42;
}
void roundtrip_and_separate_boundaries() {
  TempDir dir;
  {
    ReceivingJournal log(config(dir.file()));assert(log.status()==ReceivingJournal::Status::kOk);
    append(log,entry(ReceivingJournal::Kind::kAdmissionPending),1);
    append(log,entry(ReceivingJournal::Kind::kAdmissionCommitted),2);
    append(log,entry(ReceivingJournal::Kind::kAssessmentPending),3);
    auto owner=entry(ReceivingJournal::Kind::kOwnerAcquire);
    owner.owner=ReceivingJournal::Owner::kProposalProof;owner.owner_id.fill(11);
    append(log,owner,4);
    assert(log.resident_metadata_bytes()<4096);
  }
  ReceivingJournal log(config(dir.file()));assert(log.status()==ReceivingJournal::Status::kOk);
  assert(log.recovery_status()==ReceivingJournal::Status::kOk);
  ReceivingJournal::Entry out;
  assert(log.read(1,out)==ReceivingJournal::Status::kOk && out.kind==ReceivingJournal::Kind::kAdmissionPending);
  assert(log.read(3,out)==ReceivingJournal::Status::kOk && out.kind==ReceivingJournal::Kind::kAssessmentPending);
  assert(log.read(4,out)==ReceivingJournal::Status::kOk && out.owner==ReceivingJournal::Owner::kProposalProof);
  assert(out.evidence.absolute_offset==424 && out.evidence.generation==1 && out.evidence.digest[0]==8);
  assert(out.revision.slot==3 && out.revision.generation==11 && out.owner_id[0]==11);
  assert(log.read(5,out)==ReceivingJournal::Status::kStaleReference);
  struct stat info{};assert(::stat(dir.file().c_str(),&info)==0);
  assert(info.st_size==static_cast<off_t>(log.file_byte_ceiling()) && (info.st_mode&07777)==0600);
  ReceivingJournal locked(config(dir.file()));assert(locked.status()==ReceivingJournal::Status::kBusy);
}
void reservation_capacity_compaction_and_generations() {
  TempDir dir;ReceivingJournal log(config(dir.file(),3));
  ReceivingJournal::Reservation reservation,second;std::uint64_t sequence{};
  assert(log.reserve(4,reservation)==ReceivingJournal::Status::kResourceLimit);
  assert(log.next_sequence()==1 && log.reserve(2,reservation)==ReceivingJournal::Status::kOk);
  assert(log.reserve(1,second)==ReceivingJournal::Status::kBusy);
  assert(log.append({reservation.token+1},entry(ReceivingJournal::Kind::kAdmissionPending),sequence)==ReceivingJournal::Status::kInvalid);
  assert(log.append(reservation,entry(ReceivingJournal::Kind::kAdmissionPending),sequence)==ReceivingJournal::Status::kOk && sequence==1);
  assert(log.cancel(reservation)==ReceivingJournal::Status::kOk);
  append(log,entry(ReceivingJournal::Kind::kAdmissionCommitted),2);
  append(log,entry(ReceivingJournal::Kind::kAssessmentComplete),3);
  assert(log.reserve(1,second)==ReceivingJournal::Status::kResourceLimit);
  ReceivingJournal::Digest digest{};digest[0]=42;bool allow=false;
  assert(log.compact(2,digest,guard,&allow)==ReceivingJournal::Status::kUnknown);
  assert(log.first_sequence()==1);allow=true;
  assert(log.compact(2,digest,guard,&allow)==ReceivingJournal::Status::kOk);
  assert(log.checkpoint_cut()==2 && log.checkpoint_digest()==digest);
  append(log,entry(ReceivingJournal::Kind::kAdmissionPending,2),4);
  ReceivingJournal::Entry out;
  assert(log.read(1,out)==ReceivingJournal::Status::kStaleReference);
  assert(log.read(3,out)==ReceivingJournal::Status::kOk && out.kind==ReceivingJournal::Kind::kAssessmentComplete);
  assert(log.read(4,out)==ReceivingJournal::Status::kOk && out.producer_sequence==2);
}
void crash_and_torn_append_are_not_success() {
  TempDir dir;
  {ReceivingJournal log(config(dir.file()));assert(log.status()==ReceivingJournal::Status::kOk);}
  const auto child=::fork();assert(child>=0);
  if(child==0){
    ReceivingJournal log(config(dir.file()));ReceivingJournal::Reservation reservation;
    if(log.reserve(1,reservation)!=ReceivingJournal::Status::kOk)::_exit(3);
    struct rlimit limit{2*ReceivingJournal::kHeaderBytes,2*ReceivingJournal::kHeaderBytes};
    ::signal(SIGXFSZ,SIG_IGN);if(::setrlimit(RLIMIT_FSIZE,&limit)!=0)::_exit(4);
    std::uint64_t sequence=0;
    const auto status=log.append(reservation,entry(ReceivingJournal::Kind::kAdmissionPending),sequence);
    ::_exit(status==ReceivingJournal::Status::kUnknown && sequence==0?0:5);
  }
  int status{};assert(::waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
  ReceivingJournal log(config(dir.file()));assert(log.status()==ReceivingJournal::Status::kOk);
  assert(log.recovery_status()==ReceivingJournal::Status::kUnknown && log.next_sequence()==1);
  ReceivingJournal::Reservation reservation;
  assert(log.reserve(1,reservation)==ReceivingJournal::Status::kUnknown);
  ReceivingJournal::Entry out;assert(log.read(1,out)!=ReceivingJournal::Status::kOk);
}
void sigkill_keeps_named_owner_and_no_completion_is_invented() {
  TempDir dir;int ready[2]{};assert(::pipe(ready)==0);
  const auto child=::fork();assert(child>=0);
  if(child==0) {
    ::close(ready[0]);ReceivingJournal log(config(dir.file()));
    if(log.status()!=ReceivingJournal::Status::kOk)::_exit(2);
    auto owned=entry(ReceivingJournal::Kind::kOwnerAcquire);
    owned.owner=ReceivingJournal::Owner::kAssessmentWork;owned.owner_id.fill(42);
    append(log,owned,1);
    const unsigned char done=1;if(::write(ready[1],&done,1)!=1)::_exit(3);
    for(;;)::pause();
  }
  ::close(ready[1]);unsigned char done=0;assert(::read(ready[0],&done,1)==1 && done==1);::close(ready[0]);
  assert(::kill(child,SIGKILL)==0);int status{};
  assert(::waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
  ReceivingJournal log(config(dir.file()));ReceivingJournal::Entry out;
  assert(log.status()==ReceivingJournal::Status::kOk && log.recovery_status()==ReceivingJournal::Status::kOk);
  assert(log.read(1,out)==ReceivingJournal::Status::kOk && out.kind==ReceivingJournal::Kind::kOwnerAcquire);
  assert(out.owner==ReceivingJournal::Owner::kAssessmentWork && out.owner_id[0]==42);
  assert(log.next_sequence()==2 && log.read(2,out)==ReceivingJournal::Status::kStaleReference);
}
void old_instance_reservation_cannot_consume_reopened_work() {
  TempDir dir;ReceivingJournal::Reservation old;
  {ReceivingJournal log(config(dir.file()));assert(log.reserve(1,old)==ReceivingJournal::Status::kOk);}
  ReceivingJournal log(config(dir.file()));ReceivingJournal::Reservation current;
  assert(log.reserve(1,current)==ReceivingJournal::Status::kOk);
  std::uint64_t sequence=99;
  assert(log.append(old,entry(ReceivingJournal::Kind::kAdmissionPending),sequence)==ReceivingJournal::Status::kInvalid);
  assert(sequence==0 && log.cancel(old)==ReceivingJournal::Status::kInvalid);
  assert(log.append(current,entry(ReceivingJournal::Kind::kAdmissionPending),sequence)==ReceivingJournal::Status::kOk && sequence==1);
}
void negative_files_boot_corruption_and_owner_identity() {
  TempDir dir;
  {
    ReceivingJournal log(config(dir.file()));ReceivingJournal::Reservation reservation;std::uint64_t sequence=0;
    assert(log.reserve(1,reservation)==ReceivingJournal::Status::kOk);
    auto bad=entry(ReceivingJournal::Kind::kOwnerAcquire);
    assert(log.append(reservation,bad,sequence)==ReceivingJournal::Status::kInvalid && log.next_sequence()==1);
    bad.owner=ReceivingJournal::Owner::kRetainedRevision;bad.owner_id.fill(1);
    assert(log.append(reservation,bad,sequence)==ReceivingJournal::Status::kOk);
  }
  auto wrong=config(dir.file());wrong.boot_id[0]=1;
  {ReceivingJournal log(wrong);assert(log.status()==ReceivingJournal::Status::kWrongBoot);}
  {ReceivingJournal log(config(dir.file(),9));assert(log.status()==ReceivingJournal::Status::kCorrupt);}
  const auto fd=::open(dir.file().c_str(),O_RDWR);assert(fd>=0);
  unsigned char corrupt=0;assert(::pwrite(fd,&corrupt,1,2*ReceivingJournal::kHeaderBytes)==1);::close(fd);
  {ReceivingJournal log(config(dir.file()));assert(log.status()==ReceivingJournal::Status::kCorrupt);}
  const auto link=dir.path+"/alias";assert(::link(dir.file().c_str(),link.c_str())==0);
  {ReceivingJournal log(config(dir.file()));assert(log.status()==ReceivingJournal::Status::kUnauthorized);}
}
ReceivingJournal::Entry recovery_entry(){
  auto value=entry(ReceivingJournal::Kind::kAdmissionPending);
  value.facts.policy.fill(11);value.facts.configuration.fill(12);value.facts.model.fill(13);
  value.facts.public_key.fill(14);value.facts.prepared_boottime_ns=1000;value.facts.ingress_uid=501;
  return value;
}
std::vector<char> journal_bytes(const std::string& path){
  std::ifstream f(path,std::ios::binary);assert(f);
  return std::vector<char>(std::istreambuf_iterator<char>(f),{});
}
void legacy_golden_matches_preserved_preimage_writer(){
  TempDir dir;
  {ReceivingJournal log(config(dir.file()));append(log,entry(ReceivingJournal::Kind::kAdmissionPending),1);}
  const auto bytes=journal_bytes(dir.file());assert(bytes.size()==2560);
  std::array<unsigned char,32> hash{};unsigned length{};
  assert(EVP_Digest(bytes.data(),bytes.size(),hash.data(),&length,EVP_sha256(),nullptr)==1 && length==hash.size());
  std::string hex;constexpr char digits[]="0123456789abcdef";
  for(const auto byte:hash){hex.push_back(digits[byte>>4]);hex.push_back(digits[byte&15]);}
  // Captured from the pre-change journal source/header, not generated by this
  // implementation. SHA-256 fingerprints test artifacts only.
  assert(hex=="9c49b51050f2f37cdac0a68fccd9f4dbabd1e03c857fc6be540eb3d222269178");
}
void recovery_format_preserves_context_and_refuses_downgrade(){
  TempDir dir;auto cfg=config(dir.file());cfg.format=ReceivingJournal::Format::kRecovery;
  auto value=recovery_entry();
  {
    ReceivingJournal log(cfg);assert(log.status()==ReceivingJournal::Status::kOk);
    assert(log.file_byte_ceiling()==2*ReceivingJournal::kHeaderBytes+cfg.record_capacity*ReceivingJournal::kRecoveryRecordBytes);
    ReceivingJournal::Reservation reservation{};uint64_t sequence=99;
    assert(log.reserve(1,reservation)==ReceivingJournal::Status::kOk);
    auto bad=value;bad.facts.policy={};
    assert(log.append(reservation,bad,sequence)==ReceivingJournal::Status::kInvalid && sequence==0 && log.next_sequence()==1);
    bad=value;bad.facts.prepared_boottime_ns=1;
    assert(log.append(reservation,bad,sequence)==ReceivingJournal::Status::kInvalid && log.next_sequence()==1);
    assert(log.append(reservation,value,sequence)==ReceivingJournal::Status::kOk && sequence==1);
    auto committed=value;committed.kind=ReceivingJournal::Kind::kAdmissionCommitted;append(log,committed,2);
    auto key=value;key.kind=ReceivingJournal::Kind::kHistoricalKeyFragment;
    key.facts.key_id_bytes=200;key.facts.fragment_length=120;key.facts.fragment.fill('a');append(log,key,3);
    key.facts.fragment_offset=120;key.facts.fragment_length=80;key.facts.fragment.fill(0);
    std::fill_n(key.facts.fragment.begin(),80,'b');append(log,key,4);
  }
  {
    ReceivingJournal log(cfg);ReceivingJournal::Entry restored{};
    assert(log.status()==ReceivingJournal::Status::kOk && log.read(1,restored)==ReceivingJournal::Status::kOk);
    assert(restored.facts==value.facts && restored.kind==ReceivingJournal::Kind::kAdmissionPending);
    assert(log.read(2,restored)==ReceivingJournal::Status::kOk && restored.kind==ReceivingJournal::Kind::kAdmissionCommitted);
    assert(log.read(4,restored)==ReceivingJournal::Status::kOk && restored.facts.fragment_offset==120 && restored.facts.fragment_length==80);
    ReceivingJournal::Reservation reservation{};uint64_t sequence{};
    assert(log.reserve(1,reservation)==ReceivingJournal::Status::kOk);
    auto bad=restored;bad.facts.fragment_offset=121;
    assert(log.append(reservation,bad,sequence)==ReceivingJournal::Status::kInvalid && sequence==0);
    bad=restored;bad.facts.fragment[119]=1;
    assert(log.append(reservation,bad,sequence)==ReceivingJournal::Status::kInvalid);
    bad=value;bad.facts.fragment[0]=1;
    assert(log.append(reservation,bad,sequence)==ReceivingJournal::Status::kInvalid && log.next_sequence()==5);
    assert(log.cancel(reservation)==ReceivingJournal::Status::kOk);
  }
  const auto bytes_before=journal_bytes(dir.file());
  {ReceivingJournal legacy(config(dir.file()));assert(legacy.status()==ReceivingJournal::Status::kCorrupt);}
  {ReceivingJournal same_size_legacy(config(dir.file(),16));assert(same_size_legacy.status()==ReceivingJournal::Status::kCorrupt);}
  assert(journal_bytes(dir.file())==bytes_before);
  TempDir old;
  {ReceivingJournal legacy(config(old.file()));ReceivingJournal::Reservation reservation{};uint64_t sequence{};
   assert(legacy.reserve(1,reservation)==ReceivingJournal::Status::kOk);
   assert(legacy.append(reservation,value,sequence)==ReceivingJournal::Status::kInvalid && sequence==0);
   value.facts={};assert(legacy.append(reservation,value,sequence)==ReceivingJournal::Status::kOk);}
  auto unsupported=config(old.file());unsupported.format=ReceivingJournal::Format::kRecovery;
  const auto old_bytes=journal_bytes(old.file());
  {ReceivingJournal log(unsupported);assert(log.status()==ReceivingJournal::Status::kCorrupt);}
  assert(journal_bytes(old.file())==old_bytes);
  {ReceivingJournal legacy(config(old.file()));assert(legacy.status()==ReceivingJournal::Status::kOk);}
}
void recovery_format_torn_append_stays_unknown(){
  TempDir dir;auto cfg=config(dir.file());cfg.format=ReceivingJournal::Format::kRecovery;
  {ReceivingJournal log(cfg);assert(log.status()==ReceivingJournal::Status::kOk);}
  const auto child=::fork();assert(child>=0);
  if(child==0){
    ReceivingJournal log(cfg);ReceivingJournal::Reservation reservation{};
    if(log.reserve(1,reservation)!=ReceivingJournal::Status::kOk)::_exit(3);
    struct rlimit limit{2*ReceivingJournal::kHeaderBytes,2*ReceivingJournal::kHeaderBytes};
    ::signal(SIGXFSZ,SIG_IGN);if(::setrlimit(RLIMIT_FSIZE,&limit)!=0)::_exit(4);
    uint64_t sequence=99;
    const auto status=log.append(reservation,recovery_entry(),sequence);
    ::_exit(status==ReceivingJournal::Status::kUnknown && sequence==0?0:5);
  }
  int status{};assert(::waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
  ReceivingJournal log(cfg);ReceivingJournal::Reservation reservation{};
  assert(log.status()==ReceivingJournal::Status::kOk && log.recovery_status()==ReceivingJournal::Status::kUnknown);
  assert(log.next_sequence()==1 && log.reserve(1,reservation)==ReceivingJournal::Status::kUnknown);
  ReceivingJournal::Entry out{};assert(log.read(1,out)==ReceivingJournal::Status::kStaleReference);
}
void recovery_format_rejects_rechecksummed_invalid_facts(){
  for(int fault=0;fault<5;++fault){
    TempDir dir;auto cfg=config(dir.file());cfg.format=ReceivingJournal::Format::kRecovery;
    {ReceivingJournal log(cfg);append(log,recovery_entry(),1);}
    auto bytes=journal_bytes(dir.file());const auto offset=2*ReceivingJournal::kHeaderBytes;
    if(fault==0)bytes[offset+4]=127;
    if(fault==1)std::fill_n(bytes.begin()+offset+208,32,0);
    if(fault==2)std::fill_n(bytes.begin()+offset+336,8,0);
    if(fault==3)bytes[offset+356]=1;
    if(fault==4)bytes[offset+3]='9';
    std::array<uint8_t,32> hash{};blake3_hasher h;blake3_hasher_init(&h);
    blake3_hasher_update(&h,bytes.data()+offset,480);blake3_hasher_finalize(&h,hash.data(),hash.size());
    std::copy(hash.begin(),hash.end(),bytes.begin()+offset+480);
    const auto fd=::open(dir.file().c_str(),O_WRONLY);assert(fd>=0);
    assert(::pwrite(fd,bytes.data()+offset,512,static_cast<off_t>(offset))==512);::close(fd);
    {ReceivingJournal log(cfg);assert(log.status()==ReceivingJournal::Status::kCorrupt);}
    assert(journal_bytes(dir.file())==bytes);
  }
}
}

void assessment_result_records_preserve_domains_and_boundaries(){
  TempDir dir;auto cfg=config(dir.file());cfg.format=ReceivingJournal::Format::kRecovery;
  auto first=recovery_entry();first.kind=ReceivingJournal::Kind::kAssessmentResultFragment;
  first.result_fragment.encoded_bytes=150;first.result_fragment.length=120;first.result_fragment.bytes.fill(21);
  auto second=first;second.result_fragment.offset=120;second.result_fragment.length=30;second.result_fragment.bytes.fill(0);
  std::fill_n(second.result_fragment.bytes.begin(),30,22);
  auto complete=recovery_entry();complete.kind=ReceivingJournal::Kind::kAssessmentResultCommitted;
  complete.result_completion.encoded_bytes=150;complete.result_completion.fragments=2;complete.result_completion.record_digest.fill(31);
  complete.result_completion.prior_context_digest.fill(32);complete.result_completion.next_context_digest.fill(33);
  complete.result_completion.completed_boottime_ns=1001;
  {
    ReceivingJournal log(cfg);append(log,first,1);append(log,second,2);append(log,complete,3);
  }
  {
    ReceivingJournal log(cfg);ReceivingJournal::Entry restored{};
    assert(log.read(1,restored)==ReceivingJournal::Status::kOk&&restored.result_fragment==first.result_fragment&&restored.facts==first.facts);
    assert(log.read(2,restored)==ReceivingJournal::Status::kOk&&restored.result_fragment==second.result_fragment);
    assert(log.read(3,restored)==ReceivingJournal::Status::kOk&&restored.result_completion==complete.result_completion);
    ReceivingJournal::Reservation reserved{};uint64_t sequence{};assert(log.reserve(1,reserved)==ReceivingJournal::Status::kOk);
    auto bad=first;bad.facts.key_id_bytes=32;
    assert(log.append(reserved,bad,sequence)==ReceivingJournal::Status::kInvalid&&sequence==0&&log.next_sequence()==4);
    bad=second;bad.result_fragment.bytes[119]=1;assert(log.append(reserved,bad,sequence)==ReceivingJournal::Status::kInvalid);
    bad=first;bad.result_fragment.offset=1;assert(log.append(reserved,bad,sequence)==ReceivingJournal::Status::kInvalid);
    bad=complete;bad.result_completion.fragments=1;assert(log.append(reserved,bad,sequence)==ReceivingJournal::Status::kInvalid);
    bad=complete;bad.result_completion.completed_boottime_ns=999;assert(log.append(reserved,bad,sequence)==ReceivingJournal::Status::kInvalid);
    bad=complete;bad.result_completion.next_context_digest={};assert(log.append(reserved,bad,sequence)==ReceivingJournal::Status::kInvalid);
    bad=complete;bad.result_fragment.length=1;assert(log.append(reserved,bad,sequence)==ReceivingJournal::Status::kInvalid);
    bad=recovery_entry();bad.result_fragment.length=1;assert(log.append(reserved,bad,sequence)==ReceivingJournal::Status::kInvalid);
    assert(log.cancel(reserved)==ReceivingJournal::Status::kOk);
  }
  // Independent on-disk corruption remains a refusal even after checksum repair.
  for(const size_t byte:std::array<size_t,2>{460,352}){
    TempDir damaged;auto dc=config(damaged.file());dc.format=ReceivingJournal::Format::kRecovery;
    {ReceivingJournal log(dc);append(log,complete,1);}
    auto bytes=journal_bytes(damaged.file());const auto at=2*ReceivingJournal::kHeaderBytes;
    bytes[at+byte]=1;std::array<uint8_t,32> hash{};blake3_hasher h;blake3_hasher_init(&h);
    blake3_hasher_update(&h,bytes.data()+at,480);blake3_hasher_finalize(&h,hash.data(),hash.size());
    std::copy(hash.begin(),hash.end(),bytes.begin()+at+480);const auto fd=::open(damaged.file().c_str(),O_WRONLY);assert(fd>=0);
    assert(::pwrite(fd,bytes.data()+at,512,static_cast<off_t>(at))==512);::close(fd);
    {ReceivingJournal log(dc);assert(log.status()==ReceivingJournal::Status::kCorrupt);}
    assert(journal_bytes(damaged.file())==bytes);
  }
  TempDir legacy;ReceivingJournal old(config(legacy.file()));ReceivingJournal::Reservation reserved{};uint64_t sequence{};
  assert(old.reserve(1,reserved)==ReceivingJournal::Status::kOk);const auto before=journal_bytes(legacy.file());
  assert(old.append(reserved,first,sequence)==ReceivingJournal::Status::kInvalid&&old.next_sequence()==1);
  assert(journal_bytes(legacy.file())==before&&old.cancel(reserved)==ReceivingJournal::Status::kOk);
}

ReceivingJournal::Entry owner_pin_entry() {
  using Log=ReceivingJournal;
  auto acquire=recovery_entry();acquire.kind=Log::Kind::kOwnerPinsTransition;
  acquire.owner=Log::Owner::kAssessmentWork;acquire.owner_id.fill(71);acquire.transaction=2;
  acquire.pin_transition.operation=Log::Entry::PinTransition::Operation::kAcquire;
  acquire.pin_transition.expected_pins=1;acquire.pin_transition.resulting_pins=2;
  acquire.pin_transition.cause_sequence=1;acquire.pin_transition.cause_digest.fill(72);
  acquire.pin_transition.transition_boottime_ns=1001;
  return acquire;
}
void owner_pin_transition_records_are_exact_and_separate() {
  using Log=ReceivingJournal;
  TempDir dir;auto cfg=config(dir.file());cfg.format=Log::Format::kRecovery;
  auto acquire=owner_pin_entry();
  auto release=acquire;release.transaction=3;
  release.pin_transition.operation=Log::Entry::PinTransition::Operation::kRelease;
  release.pin_transition.expected_pins=2;release.pin_transition.resulting_pins=1;
  release.pin_transition.previous_sequence=2;
  auto reclaim=release;reclaim.transaction=4;reclaim.owner=Log::Owner::kRetainedRevision;
  reclaim.pin_transition.operation=Log::Entry::PinTransition::Operation::kReclaim;
  reclaim.pin_transition.expected_pins=1;reclaim.pin_transition.resulting_pins=0;
  reclaim.pin_transition.previous_sequence=3;
  {
    Log log(cfg);append(log,recovery_entry(),1);append(log,acquire,2);append(log,release,3);append(log,reclaim,4);
    Log::Reservation reservation{};assert(log.reserve(1,reservation)==Log::Status::kOk);
    const auto before=journal_bytes(dir.file());
    for(int fault=0;fault<19;++fault){
      auto bad=release;bad.transaction=5;
      if(fault==0)bad.owner=Log::Owner::kNone;
      if(fault==1)bad.owner_id={};
      if(fault==2)bad.pin_transition.operation=static_cast<Log::Entry::PinTransition::Operation>(99);
      if(fault==3)bad.pin_transition.expected_pins=0;
      if(fault==4)bad.pin_transition.resulting_pins=2;
      if(fault==5)bad.pin_transition.cause_sequence=5;
      if(fault==6)bad.pin_transition.cause_sequence=0;
      if(fault==7)bad.pin_transition.cause_digest={};
      if(fault==8)bad.pin_transition.previous_sequence=5;
      if(fault==9)bad.pin_transition.transition_boottime_ns=999;
      if(fault==10)bad.transaction=4;
      if(fault==11)bad.result_fragment.length=1;
      if(fault==12)bad.facts.fragment_length=1;
      if(fault==13){bad.pin_transition.operation=Log::Entry::PinTransition::Operation::kAcquire;
        bad.pin_transition.expected_pins=UINT32_MAX;bad.pin_transition.resulting_pins=0;}
      if(fault==14){bad.pin_transition.operation=Log::Entry::PinTransition::Operation::kReclaim;
        bad.owner=Log::Owner::kRetainedRevision;bad.revision.generation=0;}
      if(fault==15)bad.kind=Log::Kind::kOwnerRelease;
      if(fault==16)bad.result_completion.encoded_bytes=1;
      if(fault==17)bad.pin_transition.operation=Log::Entry::PinTransition::Operation::kNone;
      if(fault==18)bad.pin_transition.operation=Log::Entry::PinTransition::Operation::kReclaim;
      uint64_t sequence=99;assert(log.append(reservation,bad,sequence)==Log::Status::kInvalid&&sequence==0&&log.next_sequence()==5);
      assert(journal_bytes(dir.file())==before);
    }
    assert(log.cancel(reservation)==Log::Status::kOk);
  }
  {
    Log log(cfg);Log::Entry out{};
    assert(log.status()==Log::Status::kOk&&log.recovery_status()==Log::Status::kOk&&log.next_sequence()==5);
    for(const auto* expected:{&acquire,&release,&reclaim}){
      assert(log.read(expected->transaction,out)==Log::Status::kOk);
      assert(out.pin_transition==expected->pin_transition&&out.owner==expected->owner&&out.owner_id==expected->owner_id);
      assert(out.evidence.digest==expected->evidence.digest&&out.signer==expected->signer&&out.facts==expected->facts);
    }
  }
  // Verify fixed wire bytes independently of the production decoder.
  const auto bytes=journal_bytes(dir.file());const auto at=2*Log::kHeaderBytes+Log::kRecoveryRecordBytes;
  assert(static_cast<unsigned char>(bytes[at+4])==12&&bytes[at+348]==1&&bytes[at+352]==1&&bytes[at+356]==2);
  assert(bytes[at+360]==1&&bytes[at+368]==0&&bytes[at+384]==72);
  TempDir legacy;Log old(config(legacy.file()));Log::Reservation reserved{};uint64_t sequence{};
  assert(old.reserve(1,reserved)==Log::Status::kOk);const auto untouched=journal_bytes(legacy.file());
  assert(old.append(reserved,acquire,sequence)==Log::Status::kInvalid&&journal_bytes(legacy.file())==untouched);
  assert(old.cancel(reserved)==Log::Status::kOk);
}

void pin_transition_rejects_rechecksummed_malformed_records() {
  using Log=ReceivingJournal;
  for(int fault=0;fault<20;++fault){
    TempDir dir;auto cfg=config(dir.file());cfg.format=Log::Format::kRecovery;
    {Log log(cfg);append(log,recovery_entry(),1);append(log,owner_pin_entry(),2);}
    auto bytes=journal_bytes(dir.file());const auto at=2*Log::kHeaderBytes+Log::kRecoveryRecordBytes;
    if(fault==0)bytes[at+4]=13;
    if(fault==1)bytes[at+348]=0;
    if(fault==2)bytes[at+349]=1;  // Do not truncate the full-width operation.
    if(fault==3)bytes[at+5]=0;
    if(fault==4)bytes[at+5]=6;
    if(fault==5)std::fill_n(bytes.begin()+at+176,32,0);
    if(fault==6)std::fill_n(bytes.begin()+at+352,4,static_cast<char>(0xff));
    if(fault==7)bytes[at+356]=3;
    if(fault==8)bytes[at+360]=0;
    if(fault==9)bytes[at+360]=2;
    if(fault==10)std::fill_n(bytes.begin()+at+384,32,0);
    if(fault==11)bytes[at+368]=2;
    if(fault==12)std::fill_n(bytes.begin()+at+376,8,0);
    if(fault==13)bytes[at+16]=1;
    if(fault==14)bytes[at+416]=1;
    if(fault==15)bytes[at+479]=1;
    if(fault==16)std::fill_n(bytes.begin()+at+272,32,0);
    if(fault==17)bytes[at+4]=5;  // An old owner record cannot carry this payload.
    if(fault==18)std::fill_n(bytes.begin()+at+80,32,0);
    if(fault==19)bytes[at+348]=99;
    std::array<uint8_t,32> hash{};blake3_hasher hasher;blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher,bytes.data()+at,480);blake3_hasher_finalize(&hasher,hash.data(),hash.size());
    std::copy(hash.begin(),hash.end(),bytes.begin()+at+480);
    const auto fd=::open(dir.file().c_str(),O_WRONLY);assert(fd>=0);
    assert(::pwrite(fd,bytes.data()+at,512,static_cast<off_t>(at))==512);assert(::close(fd)==0);
    {Log log(cfg);assert(log.status()==Log::Status::kCorrupt);}
    assert(journal_bytes(dir.file())==bytes);
  }
}
void pin_transition_full_width_fields_preserve_wire_bytes() {
  using Log=ReceivingJournal;
  TempDir dir;auto cfg=config(dir.file());cfg.format=Log::Format::kRecovery;
  auto value=owner_pin_entry();value.pin_transition.expected_pins=0x010203ff;
  value.pin_transition.resulting_pins=0x01020400;
  value.pin_transition.transition_boottime_ns=0x0102030405060708ULL;
  {Log log(cfg);append(log,recovery_entry(),1);append(log,value,2);}
  const auto bytes=journal_bytes(dir.file());const auto at=2*Log::kHeaderBytes+Log::kRecoveryRecordBytes;
  const std::array<unsigned char,8> counts{0xff,3,2,1,0,4,2,1},time{8,7,6,5,4,3,2,1};
  for(std::size_t i=0;i<8;++i){assert(static_cast<unsigned char>(bytes[at+352+i])==counts[i]);
    assert(static_cast<unsigned char>(bytes[at+376+i])==time[i]);}
  for(std::size_t i=416;i<480;++i)assert(bytes[at+i]==0);
  Log log(cfg);Log::Entry out{};assert(log.read(2,out)==Log::Status::kOk&&out.pin_transition==value.pin_transition);
}
void pin_transition_sigkill_preserves_exact_decision_only() {
  using Log=ReceivingJournal;
  for(int last=2;last<=3;++last){
    TempDir dir;auto cfg=config(dir.file());cfg.format=Log::Format::kRecovery;
    auto release=owner_pin_entry();release.transaction=3;
    release.pin_transition.operation=Log::Entry::PinTransition::Operation::kRelease;
    release.pin_transition.expected_pins=2;release.pin_transition.resulting_pins=1;
    release.pin_transition.previous_sequence=2;
    int ready[2]{};assert(::pipe(ready)==0);const auto child=::fork();assert(child>=0);
    if(child==0){
      ::close(ready[0]);Log log(cfg);append(log,recovery_entry(),1);append(log,owner_pin_entry(),2);
      if(last==3)append(log,release,3);
      const unsigned char done=1;if(::write(ready[1],&done,1)!=1)::_exit(3);
      for(;;)::pause();
    }
    ::close(ready[1]);unsigned char done{};assert(::read(ready[0],&done,1)==1&&done==1);::close(ready[0]);
    assert(::kill(child,SIGKILL)==0);int status{};
    assert(::waitpid(child,&status,0)==child&&WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL);
    const auto before=journal_bytes(dir.file());Log log(cfg);Log::Entry out{};
    assert(log.status()==Log::Status::kOk&&log.recovery_status()==Log::Status::kOk);
    const auto expected=last==2?owner_pin_entry():release;
    assert(log.read(static_cast<uint64_t>(last),out)==Log::Status::kOk&&out.kind==Log::Kind::kOwnerPinsTransition);
    assert(out.pin_transition==expected.pin_transition&&out.owner_id==expected.owner_id);
    assert(log.next_sequence()==static_cast<uint64_t>(last+1));
    assert(log.read(static_cast<uint64_t>(last+1),out)==Log::Status::kStaleReference);
    assert(journal_bytes(dir.file())==before);  // No fabricated pin effect or completion.
  }
}
void pin_transition_torn_decision_stays_unknown() {
  using Log=ReceivingJournal;
  TempDir dir;auto cfg=config(dir.file());cfg.format=Log::Format::kRecovery;
  {Log log(cfg);append(log,recovery_entry(),1);}
  const auto child=::fork();assert(child>=0);
  if(child==0){
    Log log(cfg);Log::Reservation reservation{};if(log.reserve(1,reservation)!=Log::Status::kOk)::_exit(3);
    constexpr auto end=2*Log::kHeaderBytes+Log::kRecoveryRecordBytes;
    struct rlimit limit{end,end};::signal(SIGXFSZ,SIG_IGN);if(::setrlimit(RLIMIT_FSIZE,&limit)!=0)::_exit(4);
    uint64_t sequence=99;const auto result=log.append(reservation,owner_pin_entry(),sequence);
    ::_exit(result==Log::Status::kUnknown&&sequence==0?0:5);
  }
  int status{};assert(::waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
  const auto before=journal_bytes(dir.file());Log log(cfg);Log::Entry out{};Log::Reservation reservation{};
  assert(log.status()==Log::Status::kOk&&log.recovery_status()==Log::Status::kUnknown);
  assert(log.next_sequence()==2&&log.read(1,out)==Log::Status::kOk);
  assert(log.read(2,out)==Log::Status::kStaleReference&&log.reserve(1,reservation)==Log::Status::kUnknown);
  assert(journal_bytes(dir.file())==before);
}

int main(){pin_transition_sigkill_preserves_exact_decision_only();pin_transition_torn_decision_stays_unknown();pin_transition_rejects_rechecksummed_malformed_records();pin_transition_full_width_fields_preserve_wire_bytes();owner_pin_transition_records_are_exact_and_separate();assessment_result_records_preserve_domains_and_boundaries();roundtrip_and_separate_boundaries();reservation_capacity_compaction_and_generations();crash_and_torn_append_are_not_success();sigkill_keeps_named_owner_and_no_completion_is_invented();old_instance_reservation_cannot_consume_reopened_work();negative_files_boot_corruption_and_owner_identity();legacy_golden_matches_preserved_preimage_writer();recovery_format_preserves_context_and_refuses_downgrade();recovery_format_torn_append_stays_unknown();recovery_format_rejects_rechecksummed_invalid_facts();}
