#include "kargus/assess/receiving_checkpoint.hpp"
#include "kargus/assess/receiving_owners.hpp"
#include "kargus/assess/dag_engine.hpp"

#include <cassert>
#include <cstring>
#include <filesystem>
#include <vector>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace kargus::assess;
namespace {
struct TempDir {
  std::string path;
  TempDir(){auto name=std::filesystem::canonical(std::filesystem::temp_directory_path()).string()+"/kargus-checkpoint-XXXXXX";std::vector<char> v(name.begin(),name.end());v.push_back(0);const auto* p=::mkdtemp(v.data());assert(p);path=p;}
  ~TempDir(){std::filesystem::remove_all(path);}
};
ReceivingCheckpoint::Config config(const TempDir& dir) {
  ReceivingCheckpoint::Config out{dir.path+"/checkpoint",{},65536};out.boot_id.fill(7);return out;
}
struct Payload {
  std::vector<std::uint8_t> bytes;
  bool invoked{};
};
bool produce(void* raw,ReceivingCheckpoint::Write write,void* context) {
  auto& payload=*static_cast<Payload*>(raw);payload.invoked=true;
  for(std::size_t at=0;at<payload.bytes.size();) {
    const auto count=std::min<std::size_t>(37,payload.bytes.size()-at);
    if(!write(context,std::span<const std::uint8_t>(payload.bytes.data()+at,count)))return false;
    at+=count;
  }return true;
}
bool consume(void* raw,ReceivingCheckpoint::Read read,void* context) {
  auto& payload=*static_cast<Payload*>(raw);payload.invoked=true;return read(context,payload.bytes);
}
bool incomplete(void*,ReceivingCheckpoint::Write,void*){return false;}
void exact_descriptor_rotation_and_corruption() {
  TempDir dir;ReceivingCheckpoint::Descriptor first,second;
  Payload body{std::vector<std::uint8_t>(1024,3),false};
  {
    ReceivingCheckpoint store(config(dir));assert(store.status()==ReceivingCheckpoint::Status::kOk);
    assert(store.save(1,2,body.bytes.size(),produce,&body,{},first)==ReceivingCheckpoint::Status::kOk);
    assert(store.validate(first)==ReceivingCheckpoint::Status::kOk);
    body.bytes[0]=4;
    assert(store.save(2,3,body.bytes.size(),produce,&body,first,second)==ReceivingCheckpoint::Status::kOk);
    assert(store.save(3,4,body.bytes.size(),produce,&body,first,second)==ReceivingCheckpoint::Status::kBusy);
    assert(store.resident_metadata_bytes()<70000 && store.file_byte_ceiling()==2*(65536+256));
  }
  ReceivingCheckpoint store(config(dir));ReceivingCheckpoint::Descriptor found;
  // The exact old journal binding wins even though a newer complete slot exists.
  assert(store.find(first.journal_cut,first.digest,found)==ReceivingCheckpoint::Status::kOk && found==first);
  Payload restored{std::vector<std::uint8_t>(1024),false};
  assert(store.restore(first,consume,&restored)==ReceivingCheckpoint::Status::kOk && restored.invoked);
  assert(restored.bytes==std::vector<std::uint8_t>(1024,3));
  const auto fd=::open((config(dir).absolute_path_prefix+".1").c_str(),O_RDWR);assert(fd>=0);
  unsigned char changed=99;assert(::pwrite(fd,&changed,1,256)==1);::close(fd);
  restored.invoked=false;
  assert(store.restore(first,consume,&restored)==ReceivingCheckpoint::Status::kCorrupt && !restored.invoked);
}
void incomplete_checkpoint_never_replaces_protected_state() {
  TempDir dir;ReceivingCheckpoint store(config(dir));ReceivingCheckpoint::Descriptor first,failed;
  Payload body{{1,2,3,4},false};
  assert(store.save(1,2,4,produce,&body,{},first)==ReceivingCheckpoint::Status::kOk);
  assert(store.save(2,3,4,incomplete,nullptr,first,failed)==ReceivingCheckpoint::Status::kUnknown);
  assert(!failed.generation && store.validate(first)==ReceivingCheckpoint::Status::kOk);
  ReceivingCheckpoint::Descriptor found;
  assert(store.find(first.journal_cut,first.digest,found)==ReceivingCheckpoint::Status::kOk && found==first);
  assert(store.save(2,3,3,produce,&body,first,failed)==ReceivingCheckpoint::Status::kUnknown);
  assert(store.validate(first)==ReceivingCheckpoint::Status::kOk);
}
bool write_retained(void* raw,ReceivingCheckpoint::Write write,void* context) {
  return static_cast<RetainedState*>(raw)->write_checkpoint(write,context)==RetainedState::Status::kOk;
}
bool restore_retained(void* raw,ReceivingCheckpoint::Read read,void* context) {
  return static_cast<RetainedState*>(raw)->restore_checkpoint(read,context)==RetainedState::Status::kOk;
}
void streamed_retained_identity_and_pin_roundtrip() {
  TempDir dir;RetainedState::Config state_config;
  state_config.local_boot_id.fill(7);state_config.lifetime_capacity=8;state_config.revision_capacity=8;
  state_config.resource_capacity=8;state_config.test_only_allow_zero_index_key=true;
  RetainedState original(state_config);RetainedState::ExecInput input;
  input.anchor.host_boot_id=state_config.local_boot_id;input.anchor.cgroup_id[0]=1;
  input.anchor.birth_boottime_ns=1;input.anchor.host_pid=42;input.anchor.mount_namespace_id=7;
  input.resource_key="/bin/fixture";input.observed_boottime_ns=2;
  input.evidence.append_log_offset=424;input.evidence.archive_generation=1;input.evidence.length=100;
  input.evidence.producer_epoch=1;input.evidence.sequence=1;input.evidence.digest.fill(9);input.signer_id.fill(8);
  RetainedState::Reservation reservation;RetainedState::RevisionRef reference;
  assert(original.prepare_exec(input,3,reservation)==RetainedState::Status::kOk);
  assert(original.commit_exec(reservation,reference)==RetainedState::Status::kOk);
  assert(original.pin(reference,RetainedState::PinKind::kProposalProof)==RetainedState::Status::kOk);
  auto options=config(dir);options.payload_capacity=original.checkpoint_bytes();
  ReceivingCheckpoint::Descriptor checkpoint;
  {
    ReceivingCheckpoint store(options);assert(store.status()==ReceivingCheckpoint::Status::kOk);
    assert(store.save(1,2,original.checkpoint_bytes(),write_retained,&original,{},checkpoint)==ReceivingCheckpoint::Status::kOk);
  }
  ReceivingCheckpoint store(options);RetainedState restored(state_config);
  assert(store.restore(checkpoint,restore_retained,&restored)==ReceivingCheckpoint::Status::kOk);
  RetainedState::RevisionView view;assert(restored.resolve(reference,view)==RetainedState::Status::kOk);
  assert(view.anchor==input.anchor && view.evidence.archive_generation==1 && view.resource_key==input.resource_key);
  assert(restored.release(reference,RetainedState::PinKind::kProposalProof)==RetainedState::Status::kOk);
  assert(restored.release(reference,RetainedState::PinKind::kProposalProof)!=RetainedState::Status::kOk);
}

RetainedState::Config joint_retained_config() {
  RetainedState::Config out{};out.local_boot_id[0]=0xA5;
  out.lifetime_capacity=4;out.revision_capacity=8;out.resource_capacity=4;
  out.test_only_allow_zero_index_key=true;return out;
}
ReceivingOwners::Config joint_owners_config() {
  ReceivingOwners::Config out{};out.boot_id=joint_retained_config().local_boot_id;
  out.owner_capacity=4;out.revision_claim_capacity=4;out.detached_claim_capacity=4;
  out.test_only_allow_zero_index_key=true;return out;
}
struct JointParts {
  RetainedState retained{joint_retained_config()};
  ReceivingOwners owners{retained,joint_owners_config()};
  CausalDagEngine graph;
};
ProcessIdentity joint_identity() {
  return {"a5000000-0000-0000-0000-000000000000","49",100,77,17};
}
bool write_joint(void* raw,ReceivingCheckpoint::Write write,void* context) {
  auto& parts=*static_cast<JointParts*>(raw);std::uint64_t graph_bytes{};
  if(parts.graph.checkpoint_bytes(65536,graph_bytes)!=CausalDagEngine::CheckpointStatus::kOk)return false;
  std::array<std::uint8_t,8> encoded{};
  for(std::size_t i=0;i<8;++i)encoded[i]=static_cast<std::uint8_t>(graph_bytes>>(8*i));
  return write(context,encoded) && parts.retained.write_checkpoint(write,context)==RetainedState::Status::kOk &&
    parts.owners.write_checkpoint(write,context)==ReceivingOwners::Status::kOk &&
    parts.graph.write_checkpoint(write,context,65536)==CausalDagEngine::CheckpointStatus::kOk;
}
bool restore_joint(void* raw,ReceivingCheckpoint::Read read,void* context) {
  auto& parts=*static_cast<JointParts*>(raw);std::array<std::uint8_t,8> encoded{};
  if(!read(context,encoded))return false;
  std::uint64_t graph_bytes{};for(std::size_t i=0;i<8;++i)graph_bytes|=std::uint64_t(encoded[i])<<(8*i);
  if(graph_bytes>65536)return false;
  return parts.retained.restore_checkpoint(read,context)==RetainedState::Status::kOk &&
    parts.owners.restore_checkpoint(read,context)==ReceivingOwners::Status::kOk &&
    parts.graph.restore_checkpoint(read,context,graph_bytes,1000)==CausalDagEngine::CheckpointStatus::kOk;
}
bool joint_checkpoint_guard(void* raw,std::uint64_t cut,const ReceivingJournal::Digest& digest) noexcept {
  auto& checkpoint=*static_cast<ReceivingCheckpoint*>(raw);ReceivingCheckpoint::Descriptor descriptor;
  return checkpoint.find(cut,digest,descriptor)==ReceivingCheckpoint::Status::kOk &&
    checkpoint.validate(descriptor)==ReceivingCheckpoint::Status::kOk;
}
bool deny_joint_release(void*,const ReceivingOwners::OwnerView&) noexcept{return false;}
struct JointOwnerCapture {ReceivingOwners::OwnerView work{};std::size_t count{};};
bool capture_joint_work(void* raw,const ReceivingOwners::OwnerView& owner) noexcept {
  auto& capture=*static_cast<JointOwnerCapture*>(raw);
  if(owner.kind!=ReceivingOwners::OwnerKind::kAssessmentWork)return false;
  capture.work=owner;++capture.count;return true;
}
void jointly_checkpointed_history_and_owners_survive_process_exit(bool kill_process) {
  TempDir dir;
  const EvidenceArchive::Config archive_config{dir.path+"/archive",1<<20,16,65536};
  auto checkpoint_config=config(dir);checkpoint_config.boot_id=joint_retained_config().local_boot_id;
  const ReceivingJournal::Config journal_config{dir.path+"/journal",checkpoint_config.boot_id,16};
  int ready[2]{};assert(::pipe(ready)==0);
  const auto child=::fork();assert(child>=0);
  if(child==0){
    {
    ::close(ready[0]);JointParts parts;EvidenceArchive archive(archive_config);
    // Opaque component fixture bytes. This does not claim DSSE verification.
    const std::array<std::uint8_t,4> body{2,4,6,8};
    EvidenceArchive::Reservation archive_reservation{};EvidenceArchive::ArchiveRef reference{};
    assert(archive.prepare(body,200,archive_reservation)==EvidenceArchive::Status::kOk);
    assert(archive.commit(archive_reservation,reference)==EvidenceArchive::Status::kOk);
    assert(archive.pin(reference)==EvidenceArchive::Status::kOk);
    RetainedState::ExecInput input{};input.anchor.host_boot_id=checkpoint_config.boot_id;
    input.anchor.cgroup_id[0]=49;input.anchor.birth_boottime_ns=100;input.anchor.host_pid=77;input.anchor.mount_namespace_id=17;
    input.resource_key="/bin/joint-fixture";input.observed_boottime_ns=200;input.archive_reference_owned=true;
    input.signer_id[0]=0x51;input.evidence.append_log_offset=reference.absolute_offset;
    input.evidence.archive_generation=reference.generation;input.evidence.length=reference.length;input.evidence.digest=reference.digest;
    input.evidence.producer_epoch=9;input.evidence.sequence=1;
    RetainedState::Reservation retained_reservation{};RetainedState::RevisionRef revision{};
    assert(parts.retained.prepare_exec(input,250,retained_reservation)==RetainedState::Status::kOk);
    assert(parts.retained.commit_exec(retained_reservation,revision)==RetainedState::Status::kOk);
    const auto identity=joint_identity();DagNode node;node.id="joint-event-1";node.label="joint";node.binary_path=std::string(input.resource_key);
    node.host_boot_uuid=identity.host_boot_uuid;node.cgroup_uuid=identity.cgroup_uuid;
    node.birth_boottime_ns=identity.birth_boottime_ns;node.host_pid=identity.host_pid;node.mnt_ns_id=identity.mount_namespace_id;
    node.risk_state=StateRisk::Suspicious;node.traversal_uncertainty=true;
    const auto immutable=std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX)+node.id;
    assert(parts.graph.project_current_exec(identity,node,immutable,200,250)==ExecProjectionStatus::kAdded);
    ReceivingOwners::ClaimInput claim{};claim.archive=reference;claim.revision=revision;
    claim.signer_id=input.signer_id;claim.producer_epoch=9;claim.producer_sequence=1;claim.payload_digest[0]=0x77;
    ReceivingOwners::OwnerId work_id{};work_id[0]=0x22;
    ReceivingOwners::Reservation owner_reservation{};ReceivingOwners::OwnerHandle owner{};
    assert(parts.owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,work_id,claim,owner_reservation)==ReceivingOwners::Status::kOk);
    assert(parts.owners.commit_acquire(owner_reservation,owner)==ReceivingOwners::Status::kOk);
    assert(archive.pin(reference)==EvidenceArchive::Status::kOk);
    std::size_t scratch{};assert(parts.owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kOk);
    ReceivingJournal journal(journal_config);ReceivingJournal::Reservation transition{};
    assert(journal.reserve(3,transition)==ReceivingJournal::Status::kOk);
    ReceivingJournal::Entry entry{};entry.transaction=1;entry.evidence=reference;entry.revision=revision;
    entry.signer=claim.signer_id;entry.producer_epoch=9;entry.producer_sequence=1;entry.payload_digest=claim.payload_digest;entry.observed_boottime_ns=200;
    std::uint64_t cut{};
    for(const auto kind:{ReceivingJournal::Kind::kAdmissionPending,ReceivingJournal::Kind::kAdmissionCommitted,ReceivingJournal::Kind::kAssessmentPending}){
      entry.kind=kind;assert(journal.append(transition,entry,cut)==ReceivingJournal::Status::kOk);
    }
    assert(cut==3);
    std::uint64_t graph_bytes{};assert(parts.graph.checkpoint_bytes(65536,graph_bytes)==CausalDagEngine::CheckpointStatus::kOk);
    const auto body_bytes=8+parts.retained.checkpoint_bytes()+parts.owners.checkpoint_bytes()+graph_bytes;
    ReceivingCheckpoint checkpoint(checkpoint_config);ReceivingCheckpoint::Descriptor descriptor;
    assert(checkpoint.save(1,cut,body_bytes,write_joint,&parts,{},descriptor)==ReceivingCheckpoint::Status::kOk);
    assert(journal.compact(cut,descriptor.digest,joint_checkpoint_guard,&checkpoint)==ReceivingJournal::Status::kOk);
    const unsigned char done=1;assert(::write(ready[1],&done,1)==1);::close(ready[1]);
    if(kill_process)for(;;)::pause();
    }
    ::_exit(0);
  }
  ::close(ready[1]);pollfd descriptor{ready[0],POLLIN,0};
  const auto polled=::poll(&descriptor,1,5000);unsigned char done{};
  const bool saved=polled>0 && ::read(ready[0],&done,1)==1 && done==1;::close(ready[0]);
  if(kill_process || !saved)assert(::kill(child,SIGKILL)==0);
  int status{};assert(::waitpid(child,&status,0)==child);assert(saved);
  if(kill_process)assert(WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
  else assert(WIFEXITED(status) && WEXITSTATUS(status)==0);
  ReceivingJournal journal(journal_config);assert(journal.recovery_status()==ReceivingJournal::Status::kOk);
  assert(journal.checkpoint_cut()==3 && journal.next_sequence()==4);
  ReceivingCheckpoint checkpoint(checkpoint_config);ReceivingCheckpoint::Descriptor committed;
  assert(checkpoint.find(journal.checkpoint_cut(),journal.checkpoint_digest(),committed)==ReceivingCheckpoint::Status::kOk);
  JointParts restored;assert(checkpoint.restore(committed,restore_joint,&restored)==ReceivingCheckpoint::Status::kOk);
  EvidenceArchive archive(archive_config);assert(archive.recovered_pinned_records()==1);
  std::size_t scratch{};assert(restored.owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kOk);
  JointOwnerCapture capture;assert(restored.owners.visit_named(capture_joint_work,&capture)==ReceivingOwners::Status::kOk && capture.count==1);
  assert(capture.work.id[0]==0x22 && capture.work.claim.revision.has_value());
  RetainedState::RevisionView revision;assert(restored.retained.resolve(*capture.work.claim.revision,revision)==RetainedState::Status::kOk);
  assert(revision.evidence.sequence==1 && revision.resource_key=="/bin/joint-fixture" && revision.anchor.host_pid==77);
  const auto current=restored.graph.get_current_exec(joint_identity());assert(current);
  assert(current->immutable_revision_id==std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX)+"joint-event-1");
  const auto node=restored.graph.get_node(current->process_entity_id);assert(node && node->risk_state==StateRisk::Suspicious && node->traversal_uncertainty);
  std::array<std::uint8_t,4> body{};std::size_t written{};
  assert(archive.read_into(capture.work.claim.archive,body,written)==EvidenceArchive::Status::kOk && written==4);
  assert((body==std::array<std::uint8_t,4>{2,4,6,8}));
  ReceivingOwners::Reservation release{};
  assert(restored.owners.prepare_release(capture.work.handle,deny_joint_release,nullptr,release)==ReceivingOwners::Status::kPinned);
  EvidenceArchive::RecordView record;assert(archive.inspect(capture.work.claim.archive,record)==EvidenceArchive::Status::kOk && record.pins==2);
  ReceivingJournal::Entry unavailable;
  assert(journal.read(4,unavailable)==ReceivingJournal::Status::kStaleReference);
  // Fresh component control; no admission or assessment completion is inferred.
  EvidenceArchive::Reservation fresh{};EvidenceArchive::ArchiveRef fresh_ref{};
  assert(archive.prepare(body,300,fresh)==EvidenceArchive::Status::kOk && archive.commit(fresh,fresh_ref)==EvidenceArchive::Status::kOk);
  assert(fresh_ref.generation>capture.work.claim.archive.generation);
  assert(restored.owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kOk);
}
}

void streaming_copy_between_slots_preserves_each_buffer_owner(){
  TempDir dir;auto cfg=config(dir);cfg.payload_capacity=196608;
  ReceivingCheckpoint store(cfg);Payload body{std::vector<uint8_t>(131145),false};
  for(size_t i=0;i<body.bytes.size();++i)body.bytes[i]=static_cast<uint8_t>((i*17+i/251)%256);
  ReceivingCheckpoint::Descriptor first{},second{};
  assert(store.save(1,2,body.bytes.size(),produce,&body,{},first)==ReceivingCheckpoint::Status::kOk);
  const std::array<uint8_t,17> prefix{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17};
  struct Copy {ReceivingCheckpoint* store;ReceivingCheckpoint::Descriptor original;const std::array<uint8_t,17>* prefix;uint64_t bytes;};
  Copy copy{&store,first,&prefix,body.bytes.size()};
  const auto writer=[](void* raw,ReceivingCheckpoint::Write write,void* target){
    auto& c=*static_cast<Copy*>(raw);if(!write(target,*c.prefix))return false;
    struct ReadCopy {ReceivingCheckpoint::Write write;void* target;uint64_t bytes;};ReadCopy r{write,target,c.bytes};
    const auto reader=[](void* context,ReceivingCheckpoint::Read read,void* source){
      auto& input=*static_cast<ReadCopy*>(context);std::array<uint8_t,173> chunk{};uint64_t left=input.bytes;
      while(left){const auto n=static_cast<size_t>(std::min<uint64_t>(left,chunk.size()));
        if(!read(source,std::span<uint8_t>(chunk).first(n))||!input.write(input.target,std::span<const uint8_t>(chunk).first(n)))return false;
        left-=n;
      }return true;
    };
    return c.store->restore(c.original,reader,&r)==ReceivingCheckpoint::Status::kOk;
  };
  assert(store.save(2,3,body.bytes.size()+prefix.size(),writer,&copy,first,second)==ReceivingCheckpoint::Status::kOk);
  assert(store.validate(first)==ReceivingCheckpoint::Status::kOk&&store.validate(second)==ReceivingCheckpoint::Status::kOk);
  Payload copied{std::vector<uint8_t>(body.bytes.size()+prefix.size()),false};
  assert(store.restore(second,consume,&copied)==ReceivingCheckpoint::Status::kOk);
  assert(std::equal(prefix.begin(),prefix.end(),copied.bytes.begin()));
  assert(std::equal(body.bytes.begin(),body.bytes.end(),copied.bytes.begin()+static_cast<std::ptrdiff_t>(prefix.size())));
  Payload original{std::vector<uint8_t>(body.bytes.size()),false};
  assert(store.restore(first,consume,&original)==ReceivingCheckpoint::Status::kOk&&original.bytes==body.bytes);
  assert(store.resident_metadata_bytes()<70000); // preserve the original scratch ceiling
  struct Nested {ReceivingCheckpoint* store;ReceivingCheckpoint::Descriptor descriptor;};Nested nested{&store,first};
  const auto nested_read=[](void* raw,ReceivingCheckpoint::Read read,void* source){
    auto& n=*static_cast<Nested*>(raw);Payload unused{std::vector<uint8_t>(n.descriptor.payload_bytes),false};
    assert(n.store->validate(n.descriptor)==ReceivingCheckpoint::Status::kBusy);
    assert(n.store->restore(n.descriptor,consume,&unused)==ReceivingCheckpoint::Status::kBusy&&!unused.invoked);
    ReceivingCheckpoint::Descriptor refused{};
    assert(n.store->save(4,4,4,incomplete,nullptr,n.descriptor,refused)==ReceivingCheckpoint::Status::kBusy);
    std::array<uint8_t,173> bytes{};auto left=n.descriptor.payload_bytes;
    while(left){const auto count=static_cast<size_t>(std::min<uint64_t>(left,bytes.size()));
      if(!read(source,std::span<uint8_t>(bytes).first(count)))return false;
      left-=count;
    }return true;
  };
  assert(store.restore(first,nested_read,&nested)==ReceivingCheckpoint::Status::kOk);
  assert(store.validate(first)==ReceivingCheckpoint::Status::kOk&&store.validate(second)==ReceivingCheckpoint::Status::kOk);
}

int main(){streaming_copy_between_slots_preserves_each_buffer_owner();exact_descriptor_rotation_and_corruption();incomplete_checkpoint_never_replaces_protected_state();streamed_retained_identity_and_pin_roundtrip();jointly_checkpointed_history_and_owners_survive_process_exit(false);jointly_checkpointed_history_and_owners_survive_process_exit(true);}
