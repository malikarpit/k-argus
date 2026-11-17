// Receipt semantics exercise the real listener, not self-reported daemon logs.
#include "kargus/assess/ipc_server.hpp"
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <thread>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
using namespace kargus::assess;
#define CHECK(x) do{if(!(x)){std::cerr<<"FAILED " #x <<" line "<<__LINE__<<'\n';return 1;}}while(false)
struct Running {
 std::atomic<bool> stop{false};std::thread thread;
 ~Running(){stop=true;if(thread.joinable())thread.join();}
};
static int client(const std::string&path){int fd=::socket(AF_UNIX,SOCK_STREAM,0);if(fd<0)return -1;sockaddr_un a{};a.sun_family=AF_UNIX;std::memcpy(a.sun_path,path.c_str(),path.size()+1);timeval t{1,0};if(::setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t))||::connect(fd,reinterpret_cast<sockaddr*>(&a),sizeof(a))){::close(fd);return -1;}return fd;}
static bool receive(int fd,uint8_t*p,size_t n){size_t got=0;while(got<n){auto r=::read(fd,p+got,n-got);if(r<=0)return false;got+=static_cast<size_t>(r);}return true;}
int main(){
 char pattern[]="/tmp/kargus-local-v2-XXXXXX";char*directory=mkdtemp(pattern);CHECK(directory);std::string path=std::string(directory)+"/sock";
 {
  UdsStreamListener listener(path);listener.set_allowed_peer_uid(getuid());CHECK(listener.set_local_protocol_version(2));CHECK(listener.start());
  std::atomic<size_t> calls{0};Running run;
  run.thread=std::thread([&]{while(!run.stop){listener.poll_and_dispatch_receipts(5,[&](IngressChannel c,const uint8_t*p,size_t n){
   if(c!=IngressChannel::LOCAL_OBSERVATION||n!=1||p[0]!=0xaa){std::abort();}
   calls++;LocalReceipt receipt;receipt.outcome=LocalOutcome::Rejected;receipt.reason=LocalReason::Expired;receipt.epoch=7;receipt.sequence=9;receipt.signer.fill(0x11);receipt.payload.fill(0x22);return receipt;
  });}});
  int fd=client(path);CHECK(fd>=0);const std::array<uint8_t,8> hello{'K','A','R','G',0,2,0,2};
  for(uint8_t byte:hello)CHECK(::send(fd,&byte,1,MSG_NOSIGNAL)==1);
  std::array<uint8_t,8> response{};CHECK(receive(fd,response.data(),response.size()));CHECK(response==hello);
  const uint8_t frames[]{0,0,0,1,0xaa,0,0,0,1,0xaa};CHECK(::send(fd,frames,sizeof(frames),MSG_NOSIGNAL)==sizeof(frames));CHECK(::shutdown(fd,SHUT_WR)==0);
  std::array<uint8_t,local_receipt_bytes> wire{};
  for(int i=0;i<2;i++){CHECK(receive(fd,wire.data(),wire.size()));CHECK(wire[0]=='K'&&wire[3]=='2');CHECK(wire[4]==2&&wire[5]==2);CHECK(wire[15]==7&&wire[23]==9);CHECK(wire[24]==0x11&&wire[87]==0x22);}
  ::close(fd);CHECK(calls==2);
  // A legacy first frame must not reach the v2 callback before negotiation.
  fd=client(path);CHECK(fd>=0);const uint8_t legacy[]{0,0,0,4,1,2,3,4};CHECK(::send(fd,legacy,sizeof(legacy),MSG_NOSIGNAL)==sizeof(legacy));char byte;CHECK(::read(fd,&byte,1)<=0);::close(fd);CHECK(calls==2);
 }
 {
  const std::string peer_path=std::string(directory)+"/peer.sock";
  UdsStreamListener listener(path,peer_path);listener.set_allowed_peer_uid(getuid());
  CHECK(!listener.allowed_peer_mesh_uid().has_value());
  CHECK(!listener.start());
  listener.set_allowed_peer_mesh_uid(getuid());CHECK(listener.start());
  Running run;
  run.thread=std::thread([&]{while(!run.stop)listener.poll_and_dispatch_receipts(5,[&](IngressChannel channel,const uint8_t*,size_t){
   if(channel!=IngressChannel::PEER_MESH){std::abort();}
   MeshReceipt receipt;receipt.outcome=MeshReceiptOutcome::Retained;
   receipt.reason=MeshReceiptReason::None;receipt.receiver_boot_id.fill(0x22);receipt.work_identity.fill(0x11);receipt.request_digest.fill(0x33);return receipt;
  });});
  int fd=client(peer_path);CHECK(fd>=0);const uint8_t frame[]{0,0,0,1,0xaa};CHECK(::send(fd,frame,sizeof(frame),MSG_NOSIGNAL)==sizeof(frame));
  std::array<uint8_t,mesh_receipt_bytes> wire{};CHECK(receive(fd,wire.data(),wire.size()));
  CHECK(wire[0]=='K'&&wire[1]=='M'&&wire[2]=='R'&&wire[3]=='2');CHECK(MeshReceipt::decode(wire).has_value());::close(fd);
 }
 {
  UdsStreamListener listener(path);listener.set_allowed_peer_uid(getuid());CHECK(listener.start());Running run;
  std::atomic<size_t> calls{0};
  run.thread=std::thread([&]{while(!run.stop)listener.poll_and_dispatch_receipts(5,[&](IngressChannel,const uint8_t*p,size_t n){
   if(n!=1){std::abort();}
   calls++;LocalReceipt receipt;receipt.outcome=static_cast<LocalOutcome>(p[0]);return receipt;
  });});
  for(const auto outcome:{LocalOutcome::Rejected,LocalOutcome::Unknown,static_cast<LocalOutcome>(0),static_cast<LocalOutcome>(255),LocalOutcome::Admitted,LocalOutcome::AlreadyCommitted}) {
   int fd=client(path);CHECK(fd>=0);
   const uint8_t frame[]{0,0,0,1,static_cast<uint8_t>(outcome)};
   CHECK(::send(fd,frame,sizeof(frame),MSG_NOSIGNAL)==sizeof(frame));
   uint8_t ack[4];
   if(outcome==LocalOutcome::Rejected||outcome==LocalOutcome::Admitted||outcome==LocalOutcome::AlreadyCommitted) {
    CHECK(receive(fd,ack,4));
    const bool accepted=outcome==LocalOutcome::Admitted||outcome==LocalOutcome::AlreadyCommitted;
    CHECK(ack[0]==0&&ack[1]==0&&ack[2]==0&&ack[3]==(accepted?0:1));
   } else {
    char byte;CHECK(::read(fd,&byte,1)==0);
   }
   ::close(fd);
  }
  CHECK(calls==6);
 }
 {
  UdsStreamListener listener(path);listener.set_allowed_peer_uid(getuid());CHECK(listener.start());Running run;std::atomic<size_t>calls{0};
  run.thread=std::thread([&]{while(!run.stop)listener.poll_and_dispatch(5,[&](IngressChannel,const uint8_t*,size_t){calls++;});});
  int fd=client(path);CHECK(fd>=0);const uint8_t frame[]{0,0,0,1,0xaa};CHECK(::send(fd,frame,sizeof(frame),MSG_NOSIGNAL)==sizeof(frame));CHECK(::shutdown(fd,SHUT_WR)==0);uint8_t ack[4];CHECK(receive(fd,ack,4));CHECK(ack[0]==0&&ack[1]==0&&ack[2]==0&&ack[3]==0);::close(fd);CHECK(calls==1);
 }
 {
  // Make the prior client's EOF and a new connection ready in the same poll.
  UdsStreamListener listener(path);
  listener.set_allowed_peer_uid(getuid());
  CHECK(listener.start());
  size_t calls = 0;
  const auto callback = [&](IngressChannel, const uint8_t*, size_t) { ++calls; };
  int prior = client(path);
  CHECK(prior >= 0);
  CHECK(listener.poll_and_dispatch(100, callback) == 0);
  CHECK(listener.has_client());

  int contender = client(path);
  CHECK(contender >= 0);
  CHECK(listener.poll_and_dispatch(100, callback) == 0);
  char byte;
  CHECK(::read(contender, &byte, 1) == 0);
  CHECK(listener.has_client());
  ::close(contender);
  ::close(prior);

  int next = client(path);
  CHECK(next >= 0);
  const uint8_t frame[]{0, 0, 0, 1, 0xaa};
  CHECK(::send(next, frame, sizeof(frame), MSG_NOSIGNAL) == sizeof(frame));
  CHECK(listener.poll_and_dispatch(100, callback) == 0);
  CHECK(listener.has_client());
  CHECK(listener.poll_and_dispatch(100, callback) == 1);
  uint8_t ack[4];
  CHECK(receive(next, ack, sizeof(ack)));
  CHECK(calls == 1);
  ::close(next);
 }
 std::filesystem::remove_all(directory);std::cout<<"PASS local-v2 negotiation, typed rejection, pipelining, fragmentation, half-close and v1 compatibility\n";return 0;
}
