// Ordered v2 replay state: component proof only, no receipt/admission claim.
#include "kargus/assess/local_v2_replay.hpp"
#include "kargus/assess/crdt.hpp"
#include "blake3.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
#include <csignal>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
using Guard=kargus::assess::LocalV2Replay;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAILED " #x <<" line "<<__LINE__<<'\n';return 1;}}while(false)
int main(){
 char pattern[]="/tmp/kargus-v2-replay-XXXXXX";char*made=mkdtemp(pattern);CHECK(made);const std::string root(made),boot="12345678-1234-1234-1234-123456789abc";std::string error;Guard::Digest signer{},payload{};signer[0]=1;payload[0]=9;
 {
  Guard::Snapshot snapshot{};Guard unopened;
  CHECK(unopened.inspect(snapshot)==Guard::InspectionStatus::Unavailable);
  Guard guard;CHECK(guard.open(root+"/inspection",boot,1000,error));
  auto bytes=[&](){std::ifstream f(root+"/inspection",std::ios::binary);return std::vector<char>(std::istreambuf_iterator<char>(f),{});};
  auto before=bytes();CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Ok);
  CHECK(snapshot.used_domains==0 && snapshot.validated_time_floor==1000 && !snapshot.history_incomplete);
  CHECK(std::string(snapshot.boot.data(),snapshot.boot.size())==boot && bytes()==before);
  auto pending=guard.prepare(signer,boot,4,1,payload,1001);CHECK(pending.ticket);
  before=bytes();CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Ok && bytes()==before);
  CHECK(snapshot.used_domains==1 && snapshot.watermarks[0].signer==signer);
  CHECK(snapshot.watermarks[0].epoch==4 && snapshot.watermarks[0].sequence==1);
  CHECK(!snapshot.watermarks[0].committed && snapshot.watermarks[0].pending_records==1);
  CHECK(guard.commit(*pending.ticket));
  CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Ok);
  CHECK(snapshot.watermarks[0].committed && snapshot.watermarks[0].payload==payload && snapshot.watermarks[0].pending_records==0);
  for(uint64_t i=2;i<=70;++i){auto p=guard.prepare(signer,boot,4,i,payload,1000+i);CHECK(p.ticket && guard.commit(*p.ticket));}
  CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Ok);
  CHECK(snapshot.watermarks[0].generation==70 && snapshot.watermarks[0].sequence==70);
  auto unchanged=snapshot;before=bytes();CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Ok && snapshot==unchanged && bytes()==before);
  auto different=payload;different[0]^=1;
  CHECK(guard.inspect_receipt(signer,4,7,payload)==Guard::ReceiptInspection::Committed);
  CHECK(guard.inspect_receipt(signer,4,7,different)==Guard::ReceiptInspection::Conflict);
  CHECK(guard.inspect_receipt(signer,4,1,payload)==Guard::ReceiptInspection::NotRetained);
  CHECK(guard.inspect_receipt(signer,4,70,payload)==Guard::ReceiptInspection::Committed);
  CHECK(guard.inspect_receipt(signer,4,71,payload)==Guard::ReceiptInspection::NotRetained);
  CHECK(guard.inspect_receipt(signer,0,1,payload)==Guard::ReceiptInspection::Invalid);
  CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Ok&&snapshot==unchanged&&bytes()==before);
  auto unfinished=guard.prepare(signer,boot,4,71,payload,1071);CHECK(unfinished.ticket);
  CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Ok);unchanged=snapshot;before=bytes();
  CHECK(guard.inspect_receipt(signer,4,71,payload)==Guard::ReceiptInspection::Pending);
  CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Ok&&snapshot==unchanged&&bytes()==before);
  // Independently damage the on-disk shared mapping, without using replay APIs.
  {std::fstream file(root+"/inspection",std::ios::in|std::ios::out|std::ios::binary);file.seekp(Guard::header_bytes+6*Guard::record_bytes+40);file.put('X');}
  before=bytes();CHECK(guard.inspect(snapshot)==Guard::InspectionStatus::Corrupt);
  CHECK(snapshot==Guard::Snapshot{} && bytes()==before);
  CHECK(guard.inspect_receipt(signer,4,70,payload)==Guard::ReceiptInspection::Corrupt&&bytes()==before);
 }
 {
  const auto first=Guard::producer_replica_id(boot,"verified-key",1);
  const auto restarted=Guard::producer_replica_id(boot,"verified-key",2);
  const auto rekeyed=Guard::producer_replica_id(boot,"another-verified-key",1);
  CHECK(first && restarted && rekeyed && *first!=*restarted && *first!=*rekeyed);
  CHECK(Guard::producer_replica_id(boot,"verified-key",1)==first);
  CHECK(Guard::producer_replica_id("22345678-1234-1234-1234-123456789abc","verified-key",1)!=first);
  CHECK(!Guard::producer_replica_id("00000000-0000-0000-0000-000000000000","verified-key",1));
  CHECK(!Guard::producer_replica_id("12345678_1234-1234-1234-123456789abc","verified-key",1));
  CHECK(!Guard::producer_replica_id(boot,"",1));CHECK(!Guard::producer_replica_id(boot,"verified-key",0));
  kargus::assess::EpistemicMultiValueRegister state;
  state.update("same-lifetime","MALICIOUS",0.8,100,*first,1);
  state.update("same-lifetime","BENIGN",0.8,101,*restarted,1);
  CHECK(state.siblings().size()==2 && state.is_shield_triggered());
  CHECK(state.siblings()[0].dot!=state.siblings()[1].dot);
  uint64_t encoded{};
  CHECK(state.checkpoint_bytes(65536,encoded)==kargus::assess::EpistemicMultiValueRegister::CheckpointStatus::kOk);
  const auto maximum=Guard::producer_replica_id(boot,"verified-key",UINT64_MAX);CHECK(maximum);
  // Independent byte transcript, including the domain terminator and epoch bits.
  Guard::Digest key_digest{},digest{};blake3_hasher hasher;blake3_hasher_init(&hasher);
  const std::string key="verified-key";blake3_hasher_update(&hasher,key.data(),key.size());
  blake3_hasher_finalize(&hasher,key_digest.data(),key_digest.size());
  static constexpr char domain[]="kargus.local-producer-stream.v2";
  std::vector<uint8_t> transcript(domain,domain+sizeof(domain));
  transcript.insert(transcript.end(),boot.begin(),boot.end());
  transcript.insert(transcript.end(),key_digest.begin(),key_digest.end());
  transcript.insert(transcript.end(),8,255);
  blake3_hasher_init(&hasher);blake3_hasher_update(&hasher,transcript.data(),transcript.size());
  blake3_hasher_finalize(&hasher,digest.data(),digest.size());
  const char hex[]="0123456789abcdef";std::string expected="producer:v2:";
  for(const auto byte:digest){expected.push_back(hex[byte>>4]);expected.push_back(hex[byte&15]);}
  CHECK(*maximum==expected);
 }
 {
  Guard guard;CHECK(guard.open(root+"/state",boot,100,error));
  CHECK(!guard.lookup(signer,boot,1,1,payload,100));CHECK(guard.pending_count()==0);
  auto p=guard.prepare(signer,boot,1,1,payload,101);CHECK(p.status==Guard::Status::Prepared&&p.ticket&&!p.gap);CHECK(guard.pending_count()==1);CHECK(guard.commit(*p.ticket));CHECK(!guard.commit(*p.ticket));
  CHECK(guard.prepare(signer,boot,1,1,payload,102).status==Guard::Status::AlreadyCommitted);
  CHECK(guard.lookup(signer,boot,1,1,payload,102)==Guard::Status::AlreadyCommitted);CHECK(guard.pending_count()==0);
  auto changed=payload;changed[0]++;CHECK(guard.prepare(signer,boot,1,1,changed,103).status==Guard::Status::Conflict);
  p=guard.prepare(signer,boot,1,3,payload,104);CHECK(p.status==Guard::Status::Prepared&&p.gap);CHECK(guard.commit(*p.ticket));
  CHECK(guard.prepare(signer,boot,1,2,payload,105).status==Guard::Status::Replayed);
  p=guard.prepare(signer,boot,2,1,payload,106);CHECK(p.status==Guard::Status::Prepared);CHECK(guard.commit(*p.ticket));
  CHECK(guard.prepare(signer,boot,1,4,payload,107).status==Guard::Status::Replayed);
  p=guard.prepare(signer,boot,2,2,payload,108);CHECK(p.status==Guard::Status::Prepared); // Interrupted before receiving-state commit.
  Guard locked;CHECK(!locked.open(root+"/state",boot,109,error));
 }
 {
  Guard guard;CHECK(guard.open(root+"/state",boot,110,error));CHECK(guard.pending_count()==1);CHECK(guard.history_uncertain());
  CHECK(guard.prepare(signer,boot,2,2,payload,111).status==Guard::Status::Unknown);
  CHECK(guard.prepare(signer,boot,2,1,payload,112).status==Guard::Status::AlreadyCommitted);
  for(uint64_t seq=3;seq<100;seq++){auto p=guard.prepare(signer,boot,2,seq,payload,113+seq);CHECK(p.status==Guard::Status::Prepared&&guard.commit(*p.ticket));}
  CHECK(guard.prepare(signer,boot,2,1,payload,213).status==Guard::Status::Replayed);CHECK(guard.history_uncertain());
  CHECK(guard.prepare(signer,"wrong-boot",3,1,payload,214).status==Guard::Status::WrongBoot);
  CHECK(guard.prepare(signer,boot,0,1,payload,215).status==Guard::Status::Invalid);
  for(size_t n=2;n<=Guard::domains;n++){auto other=signer;other[0]=static_cast<uint8_t>(n);auto p=guard.prepare(other,boot,1,1,payload,216+n);CHECK(p.status==Guard::Status::Prepared&&guard.commit(*p.ticket));}
  auto full=signer;full[0]=99;CHECK(guard.prepare(full,boot,1,1,payload,300).status==Guard::Status::ResourceLimit);
  CHECK(guard.prepare(signer,boot,2,100,payload,299).status==Guard::Status::Unavailable);
  CHECK(guard.prepare(signer,boot,2,100,payload,301).status==Guard::Status::Unavailable);
 }
 {Guard guard;CHECK(!guard.open(root+"/state",boot,100,error));}
 // A clean replay commit does not persist the graph/assessment state. Reopen
 // must conservatively mark that missing historical context, even with no
 // interrupted transactions. Exact retries still confirm the previous commit.
 {Guard guard;CHECK(guard.open(root+"/clean",boot,400,error));auto p=guard.prepare(signer,boot,1,1,payload,401);CHECK(p.status==Guard::Status::Prepared&&guard.commit(*p.ticket));CHECK(!guard.history_uncertain());}
 {Guard guard;CHECK(guard.open(root+"/clean",boot,402,error));CHECK(guard.pending_count()==0);CHECK(guard.history_uncertain());CHECK(guard.prepare(signer,boot,1,1,payload,403).status==Guard::Status::AlreadyCommitted);}
 // Parent independently kills a writer after pending publication: a new process
 // must preserve UNKNOWN instead of admitting that identity again.
 int ready[2];CHECK(pipe(ready)==0);pid_t child=fork();CHECK(child>=0);
 if(child==0){close(ready[0]);Guard guard;if(!guard.open(root+"/crash",boot,500,error))_exit(3);auto p=guard.prepare(signer,boot,9,1,payload,501);if(p.status!=Guard::Status::Prepared)_exit(4);char c='P';if(write(ready[1],&c,1)!=1)_exit(5);for(;;)pause();}
 close(ready[1]);char c;CHECK(read(ready[0],&c,1)==1&&c=='P');close(ready[0]);CHECK(kill(child,SIGKILL)==0);int status;CHECK(waitpid(child,&status,0)==child&&WIFSIGNALED(status));
 {Guard guard;CHECK(guard.open(root+"/crash",boot,502,error));CHECK(guard.prepare(signer,boot,9,1,payload,503).status==Guard::Status::Unknown);auto p=guard.prepare(signer,boot,9,2,payload,504);CHECK(p.status==Guard::Status::Prepared&&guard.commit(*p.ticket));}
 // A damaged record is retained and refused, including on a second reopen.
 {std::fstream file(root+"/crash",std::ios::in|std::ios::out|std::ios::binary);file.seekp(Guard::header_bytes+Guard::record_bytes+40);file.put('X');}
 for(int i=0;i<2;i++){Guard guard;CHECK(!guard.open(root+"/crash",boot,600,error));CHECK(error=="INVALID_INPUT");}
 CHECK(symlink("state",(root+"/alias").c_str())==0);{Guard guard;CHECK(!guard.open(root+"/alias",boot,600,error));}
 CHECK(chmod((root+"/state").c_str(),0644)==0);{Guard guard;CHECK(!guard.open(root+"/state",boot,600,error));}
 std::filesystem::remove_all(root);std::cout<<"PASS local-v2-replay mapping_bytes="<<Guard::mapping_bytes<<'\n';return 0;
}
