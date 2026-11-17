#include "kargus/assess/receiver_checkpoint.hpp"
#include "kargus/assess/durable_receiving.hpp"
#include "kargus/assess/assessment_completion_log.hpp"
#include "kargus/assess/assessment_publication.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include "blake3.h"
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <iostream>
#include <memory>
#include <string>
#include <vector>
#include <type_traits>
#include <sys/wait.h>
#include <sys/resource.h>
#include <csignal>
#include <unistd.h>
using namespace kargus::assess;
namespace {
// Independent signed-wire fixture, shared in meaning with the receiving-store
// component oracle. No production encoder or checkpoint writer creates it.
constexpr char kBoot[] = "123e4567-e89b-12d3-a456-426614174000";
constexpr char kCgroup[] = "42";
constexpr char kV2Type[] = "application/vnd.kargus.local-observation.v2+proto";

enum class TestModality { kExec, kConnect, kFile, kFork, kExit };

struct TempDir {
  std::string path;
  TempDir() {
    auto pattern = std::filesystem::canonical(std::filesystem::temp_directory_path()).string() +
                   "/kargus-receiving-store.XXXXXX";
    std::vector<char> mutable_pattern(pattern.begin(), pattern.end());
    mutable_pattern.push_back('\0');
    const auto* created = ::mkdtemp(mutable_pattern.data());
    assert(created != nullptr);
    path = created;
  }
  ~TempDir() { std::filesystem::remove_all(path); }
  std::string file(const char* name) const { return path + "/" + name; }
};

void encode_varint(std::uint64_t value, std::vector<std::uint8_t>& out) {
  while (value >= 0x80) {
    out.push_back(static_cast<std::uint8_t>((value & 0x7f) | 0x80));
    value >>= 7;
  }
  out.push_back(static_cast<std::uint8_t>(value));
}

void encode_tag(std::uint32_t field, std::uint32_t wire, std::vector<std::uint8_t>& out) {
  encode_varint((field << 3) | wire, out);
}

void encode_bytes(std::uint32_t field, std::span<const std::uint8_t> bytes,
                  std::vector<std::uint8_t>& out) {
  encode_tag(field, 2, out);
  encode_varint(bytes.size(), out);
  out.insert(out.end(), bytes.begin(), bytes.end());
}

void encode_string(std::uint32_t field, const std::string& value,
                   std::vector<std::uint8_t>& out) {
  encode_bytes(field, std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(value.data()), value.size()), out);
}

void encode_integer(std::uint32_t field, std::uint64_t value,
                    std::vector<std::uint8_t>& out) {
  encode_tag(field, 0, out);
  encode_varint(value, out);
}

std::string key_id(const std::array<std::uint8_t, 32>& public_key) {
  std::array<std::uint8_t, 32> digest{};
  blake3_hasher hasher;
  blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, public_key.data(), public_key.size());
  blake3_hasher_finalize(&hasher, digest.data(), digest.size());
  static constexpr char hex[] = "0123456789abcdef";
  std::string result;
  for (std::size_t i = 0; i < 16; ++i) {
    result.push_back(hex[digest[i] >> 4]);
    result.push_back(hex[digest[i] & 15]);
  }
  return result;
}

std::array<std::uint8_t, 32> hash_bytes(std::span<const std::uint8_t> bytes) {
  std::array<std::uint8_t, 32> value{};
  blake3_hasher hasher;
  blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, bytes.data(), bytes.size());
  blake3_hasher_finalize(&hasher, value.data(), value.size());
  return value;
}

std::vector<std::uint8_t> make_signed_observation(
    TestModality modality, std::uint64_t sequence,
    ProtoDecoder::TrustedEvidenceKeys& trusted_keys,
    std::uint64_t birth_time_ns = 1'000'000,
    std::uint64_t child_birth_time_ns = 1'050'000,
    std::uint32_t child_pid = 4343,
    std::uint64_t producer_epoch = 7,
    std::uint8_t signer_seed = 9, std::string_view key_override = {}, uint64_t time_offset = 0, std::string_view executable_path = "/usr/bin/fixture", bool child_exec = false) {
  std::vector<std::uint8_t> anchor;
  encode_string(1, kBoot, anchor);
  encode_string(2, child_exec ? "43" : kCgroup, anchor);
  encode_integer(3, child_exec ? child_birth_time_ns : birth_time_ns, anchor);
  encode_integer(4, child_exec ? child_pid : 4242, anchor);
  encode_integer(5, 4026531840ULL, anchor);

  std::vector<std::uint8_t> modality_payload;
  std::uint32_t modality_field = 5;
  if (modality == TestModality::kExec) {
    encode_bytes(1, anchor, modality_payload);
    encode_string(2, std::string(executable_path), modality_payload);
    if (child_exec) {
      std::vector<std::uint8_t> parent;
      encode_string(1, kBoot, parent);encode_string(2, kCgroup, parent);
      encode_integer(3, birth_time_ns, parent);encode_integer(4, 4242, parent);
      encode_integer(5, 4026531840ULL, parent);
      encode_integer(9, 4242, modality_payload);encode_bytes(10, parent, modality_payload);
    }
  } else if (modality == TestModality::kConnect) {
    modality_field = 6;
    encode_bytes(1, anchor, modality_payload);
    encode_integer(2, 2, modality_payload);
    encode_string(3, "192.0.2.1", modality_payload);
    encode_integer(4, 443, modality_payload);
    encode_integer(5, 6, modality_payload);
  } else if (modality == TestModality::kFile) {
    modality_field = 7;
    encode_bytes(1, anchor, modality_payload);
    encode_string(2, "/tmp/fixture", modality_payload);
    encode_integer(3, 0, modality_payload);
    encode_integer(4, 0644, modality_payload);
    encode_integer(5, 1234, modality_payload);
    encode_integer(6, 7, modality_payload);
  } else {
    modality_field = 8;
    encode_bytes(1, anchor, modality_payload);
    encode_integer(2, modality == TestModality::kFork ? KARGUS_LIFECYCLE_FORK
                                                       : KARGUS_LIFECYCLE_EXIT,
                   modality_payload);
    encode_integer(3, modality == TestModality::kFork ? child_pid : 4242, modality_payload);
    encode_integer(4, 0, modality_payload);
    if (modality == TestModality::kFork) {
      std::vector<std::uint8_t> child_anchor;
      encode_string(1, kBoot, child_anchor);
      encode_string(2, "43", child_anchor);
      encode_integer(3, child_birth_time_ns, child_anchor);
      encode_integer(4, child_pid, child_anchor);
      encode_integer(5, 4026531840ULL, child_anchor);
      encode_bytes(7, child_anchor, modality_payload);
    }
  }

  std::vector<std::uint8_t> temporal;
  const auto event_time = time_offset + 1'100'000 + sequence * 100'000;
  encode_integer(1, event_time, temporal);
  encode_integer(2, event_time + 100'000, temporal);
  encode_integer(3, event_time + 200'000, temporal);
  encode_integer(4, event_time + 300'000, temporal);
  encode_integer(5, time_offset + 10'000'000, temporal);

  std::vector<std::uint8_t> observation;
  encode_string(1, "event-" + std::to_string(sequence), observation);
  encode_bytes(2, temporal, observation);
  const auto syscall_type = modality == TestModality::kExec ? 1
      : modality == TestModality::kConnect ? 2
      : modality == TestModality::kFile ? 3 : 4;
  encode_integer(3, syscall_type, observation);
  encode_integer(4, sequence, observation);
  encode_bytes(modality_field, modality_payload, observation);

  std::vector<std::uint8_t> local_v2;
  encode_bytes(1, observation, local_v2);
  encode_integer(2, producer_epoch, local_v2);
  encode_integer(3, sequence, local_v2);
  encode_integer(4, 1, local_v2);
  encode_integer(5, (modality == TestModality::kFork || modality == TestModality::kExit) ? 2 : 1,
                 local_v2);

  std::array<std::uint8_t, 32> seed{};
  seed[0] = signer_seed;  // Deterministic test-only Ed25519 seed.
  using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
  Pkey private_key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                 seed.data(), seed.size()), EVP_PKEY_free);
  assert(private_key);
  std::array<std::uint8_t, 32> public_key{};
  std::size_t public_length = public_key.size();
  assert(EVP_PKEY_get_raw_public_key(private_key.get(), public_key.data(), &public_length) == 1);
  assert(public_length == public_key.size());
  const auto signer_key_id = key_override.empty()?key_id(public_key):std::string(key_override);
  trusted_keys.emplace(signer_key_id, public_key);

  const std::string pae = "DSSEv1 " + std::to_string(sizeof(kV2Type) - 1) + " " + kV2Type + " " +
      std::to_string(local_v2.size()) + " " +
      std::string(reinterpret_cast<const char*>(local_v2.data()), local_v2.size());
  Context context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  assert(context);
  assert(EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, private_key.get()) == 1);
  std::array<std::uint8_t, 64> signature{};
  std::size_t signature_length = signature.size();
  assert(EVP_DigestSign(context.get(), signature.data(), &signature_length,
      reinterpret_cast<const std::uint8_t*>(pae.data()), pae.size()) == 1);
  assert(signature_length == signature.size());

  std::vector<std::uint8_t> payload_type;
  encode_string(1, kV2Type, payload_type);
  encode_bytes(2, local_v2, payload_type);
  std::vector<std::uint8_t> signature_entry;
  encode_string(1, signer_key_id, signature_entry);
  encode_bytes(2, signature, signature_entry);
  encode_bytes(3, signature_entry, payload_type);
  return payload_type;
}

std::vector<std::uint8_t> make_signed_exec(
    std::uint64_t sequence, ProtoDecoder::TrustedEvidenceKeys& trusted_keys,
    std::uint64_t birth_time_ns = 1'000'000) {
  return make_signed_observation(TestModality::kExec, sequence, trusted_keys, birth_time_ns);
}

std::array<std::uint8_t, 16> boot_bytes() {
  const std::array<std::uint8_t, 16> result{
      0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3,
      0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
  return result;
}

RetainedState::Config retained_config() {
  RetainedState::Config cfg{};
  cfg.local_boot_id = boot_bytes();
  cfg.lifetime_capacity = 8;
  cfg.revision_capacity = 16;
  cfg.resource_capacity = 8;
  cfg.signer_capacity = 8;
  cfg.test_only_allow_zero_index_key = true;
  return cfg;
}


} // fixture helpers

namespace {
using Coordinator=ReceiverCheckpoint;
static_assert(!std::is_default_constructible_v<Coordinator::CommittedCut>);
ReceivingOwners::Config owners_config(){
    ReceivingOwners::Config c{};c.boot_id=boot_bytes();c.owner_capacity=8;
    c.revision_claim_capacity=8;c.detached_claim_capacity=8;c.test_only_allow_zero_index_key=true;return c;
}
HistoricalVerificationCatalog::Config historical_config(){return {boot_bytes(),32,1024};}
Coordinator::Config config(){
    Coordinator::Config c{};std::copy_n(kBoot,36,c.context.boot.begin());
    c.context.configuration[0]=1;c.context.model[0]=2;
    c.analytical={boot_bytes(),1U<<20,8,8};c.byte_limit=4U<<20;
    c.graph_byte_limit=1U<<20;c.work_byte_limit=RuntimeReceivingParticipant::kWorkByteCeiling;
    c.reconciliation_byte_limit=1U<<20;return c;
}
struct State {
    HistoricalVerificationCatalog historical{historical_config()};
    RetainedState retained{retained_config()};
    ReceivingOwners owners{retained,owners_config()};
    CausalDagEngine graph;
    LocalAnalyticalCheckpoint::WindowMap windows;
    LocalAnalyticalCheckpoint::RegisterMap registers;
    RuntimeReceivingParticipant work;
    explicit State(EvidenceArchive& archive,ReceivingOwners::Config owner_cfg=owners_config(),RetainedState::Config retained_cfg=retained_config())
        :retained(retained_cfg),owners(retained,owner_cfg),work(graph,archive,retained){}
    Coordinator::Parts parts(){return {historical,retained,owners,graph,windows,registers,work};}
};
void populate(State& s,LocalV2Replay& replay,EvidenceArchive& archive){
    ProtoDecoder::TrustedEvidenceKeys keys;
    auto first=make_signed_exec(1,keys);const auto second=make_signed_exec(2,keys);
    // A valid historical signer may precede the signer enrolled at admission.
    // Recovery must use the saved selected signer, not whichever verifies first.
    ProtoDecoder::TrustedEvidenceKeys other_keys;
    const auto other=make_signed_observation(TestModality::kExec,1,other_keys,1'000'000,1'050'000,4343,7,8);
    const auto other_verified=ProtoDecoder::parse_and_verify_evidence_object(other.data(),other.size(),other_keys);
    assert(other_verified);
    std::vector<uint8_t> signature,prefix;
    encode_string(1,other_verified->get().signatures.front().key_id,signature);
    encode_bytes(2,other_verified->get().signatures.front().sig,signature);encode_bytes(3,signature,prefix);
    prefix.insert(prefix.end(),first.begin(),first.end());first=std::move(prefix);
    ReceivingStore store(replay,archive,s.retained,keys,s.work);ReceivingStore::Receipt receipt{};
    assert(store.receive_exec(first,5'000'001,receipt)==ReceivingStore::Outcome::kAccepted);
    assert(store.receive_exec(second,5'000'002,receipt)==ReceivingStore::Outcome::kAccepted);
    const auto cfg=config();
    assert(s.historical.remember(keys.begin()->first,keys.begin()->second,cfg.context.configuration,5'000'001)==HistoricalVerificationCatalog::Status::Ok);
    assert(s.historical.remember(other_keys.begin()->first,other_keys.begin()->second,cfg.context.configuration,5'000'001)==HistoricalVerificationCatalog::Status::Ok);
    struct Context {State* state;const ProtoDecoder::TrustedEvidenceKeys* keys;
        const std::vector<uint8_t>* first;const std::vector<uint8_t>* second;} ctx{&s,&keys,&first,&second};
    const auto visit=[](void* raw,const ObservationAssessmentWork& work) noexcept {
        auto& c=*static_cast<Context*>(raw);
        const auto& bytes=work.producer_sequence==1?*c.first:*c.second;
        auto verified=ProtoDecoder::parse_and_verify_evidence_object(bytes.data(),bytes.size(),*c.keys);
        assert(verified && verified->get().exec_payload);
        ReceivingOwners::ClaimInput claim{};claim.archive={work.evidence.append_log_offset,
            work.evidence.archive_generation,work.evidence.length,work.evidence.digest};
        if(work.producer_sequence!=1)claim.revision=work.revision;
        claim.signer_id=hash_bytes({reinterpret_cast<const uint8_t*>(work.verified_signer_key_id.data()),work.verified_signer_key_id.size()});
        claim.producer_epoch=work.producer_epoch;claim.producer_sequence=work.producer_sequence;
        claim.payload_digest=hash_bytes(verified->get().raw_payload);
        ReceivingOwners::OwnerId id{};id[0]='W';id[31]=static_cast<uint8_t>(work.producer_sequence);
        ReceivingOwners::Reservation reservation{};ReceivingOwners::OwnerHandle handle{};
        assert(c.state->owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,id,claim,reservation)==ReceivingOwners::Status::kOk);
        assert(c.state->owners.commit_acquire(reservation,handle)==ReceivingOwners::Status::kOk);
        EvidenceItemView item{};const auto& event=*verified->get().exec_payload;
        item.evidence_id=event.event_id;item.target_entity_id="cgroup:42";
        item.causal_root_id="proc:v1:"+std::string(kBoot)+":42:1000000:4242:4026531840";
        item.host_identity=kBoot;item.source_sensor_id=kBoot;item.upstream_input_id="ebpf-lsm";
        item.administrative_domain_id="default-mesh";item.signing_key_id=work.verified_signer_key_id;
        item.occurred_at_ns=event.observed_time_ns;
        c.state->windows[item.target_entity_id].push_back(item);return true;
    };
    assert(s.work.visit_work(visit,&ctx)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk);
    const auto target=s.graph.get_current_exec(s.work.next_assessment()->identity)->process_entity_id;
    EpistemicMultiValueRegister left,right;
    left.update(target,"BENIGN",0.8,1'300'000,"fixture-left",1);
    right.update(target,"MALICIOUS",0.7,1'400'000,"fixture-right",1);
    s.registers.emplace(target,left.join(right));
    assert(s.registers.at(target).siblings().size()==2);
}
struct Buffer {std::vector<uint8_t> bytes;};
bool collect(void* raw,ReceivingCheckpoint::Read read,void* ctx){
    auto& b=*static_cast<Buffer*>(raw);return read(ctx,b.bytes);
}
bool produce(void* raw,ReceivingCheckpoint::Write write,void* ctx){return write(ctx,static_cast<Buffer*>(raw)->bytes);}
void process_reopen_and_malformed_sections(){
    TempDir dir;const auto cfg=config();
    const EvidenceArchive::Config archive_cfg{dir.file("archive"),1U<<20,128,65536};
    const ReceivingCheckpoint::Config cp_cfg{dir.file("checkpoint"),boot_bytes(),cfg.byte_limit};
    int pipefd[2]{};assert(::pipe(pipefd)==0);const auto child=::fork();assert(child>=0);
    if(child==0){
        ReceivingCheckpoint::Descriptor selected{};
        {
        ::close(pipefd[0]);LocalV2Replay replay;std::string error;
        assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
        EvidenceArchive archive(archive_cfg);State s(archive);populate(s,replay,archive);
        Coordinator coordinator(cfg,s.parts(),archive,replay);RecoveryBinding binding{};
        binding.context=cfg.context;binding.checkpoint_generation=1;
        assert(replay.inspect(binding.replay)==LocalV2Replay::InspectionStatus::Ok);
        ReceivingCheckpoint checkpoint(cp_cfg);
        assert(coordinator.save(checkpoint,binding,5'000'100,{},selected)==Coordinator::Status::Ok);
        }
        assert(::write(pipefd[1],&selected,sizeof(selected))==static_cast<ssize_t>(sizeof(selected)));
        ::close(pipefd[1]);::_exit(0);
    }
    ::close(pipefd[1]);ReceivingCheckpoint::Descriptor selected{};
    assert(::read(pipefd[0],&selected,sizeof(selected))==static_cast<ssize_t>(sizeof(selected)));::close(pipefd[0]);
    int exit_status{};assert(::waitpid(child,&exit_status,0)==child && WIFEXITED(exit_status) && WEXITSTATUS(exit_status)==0);
    LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'100,error));
    EvidenceArchive archive(archive_cfg);ReceivingCheckpoint checkpoint(cp_cfg);
    assert(archive.recovered_pinned_records()==2);
    std::array<uint8_t,ProtoDecoder::MAX_FRAME_SIZE> scratch{};
    const RecoveryJournalAnchor anchor{0,1,selected.digest};
    State restored(archive);Coordinator coordinator(cfg,restored.parts(),archive,replay);
    assert(coordinator.restore(checkpoint,selected,anchor,5'000'200,scratch)==Coordinator::Status::Ok);
    assert(coordinator.state()==RecoveryState::Ready);
    const ReceivingJournal::Config journal_cfg{dir.file("journal"),boot_bytes(),16,ReceivingJournal::Format::kRecovery};
    ReceivingJournal journal(journal_cfg);
    assert(journal.status()==ReceivingJournal::Status::kOk && journal.format()==ReceivingJournal::Format::kRecovery);
    assert(!coordinator.selected_cut(checkpoint,journal));
    struct Selection {ReceivingCheckpoint* checkpoint;ReceivingCheckpoint::Descriptor descriptor;} selection{&checkpoint,selected};
    const auto guard=[](void* raw,uint64_t cut,const ReceivingJournal::Digest& hash)noexcept{
        const auto& s=*static_cast<Selection*>(raw);
        return cut==s.descriptor.journal_cut && hash==s.descriptor.digest &&
            s.checkpoint->validate(s.descriptor)==ReceivingCheckpoint::Status::kOk;
    };
    assert(journal.compact(selected.journal_cut,selected.digest,guard,&selection)==ReceivingJournal::Status::kOk);
    const auto witness=coordinator.selected_cut(checkpoint,journal);assert(witness);
    assert(witness->checkpoint()==selected && witness->binding().context==cfg.context && witness->binding().checkpoint_generation==1);
    assert(witness->binding().replay.used_domains==1 && witness->binding().replay.watermarks[0].sequence==2);
    assert(witness->history_incomplete()); // Reopen uncertainty is never cleared.
    {
      ReceivingJournal locked(journal_cfg);
      assert(locked.status()==ReceivingJournal::Status::kBusy && !coordinator.selected_cut(checkpoint,locked));
      ReceivingCheckpoint missing({dir.file("missing-checkpoint"),boot_bytes(),cfg.byte_limit});
      assert(!coordinator.selected_cut(missing,journal));
      assert(coordinator.selected_cut(checkpoint,journal));
    }
    auto legacy_cfg=journal_cfg;legacy_cfg.absolute_path=dir.file("legacy-journal");legacy_cfg.format=ReceivingJournal::Format::kLegacy;
    ReceivingJournal legacy(legacy_cfg);
    assert(legacy.status()==ReceivingJournal::Status::kOk && legacy.format()==ReceivingJournal::Format::kLegacy);
    assert(legacy.compact(selected.journal_cut,selected.digest,guard,&selection)==ReceivingJournal::Status::kOk);
    assert(!coordinator.selected_cut(checkpoint,legacy));
    assert(restored.retained.live_revisions()==2 && restored.graph.node_count()==1);
    assert(restored.work.outstanding_assessments()==2 && restored.owners.live_owners()==2);
    assert(restored.work.next_assessment()->producer_sequence==1);
    struct Expected {State* state;EvidenceArchive* archive;std::span<uint8_t> scratch;size_t sequence{};RetainedState::RevisionRef previous{};} expected{&restored,&archive,scratch};
    const auto check_work=[](void* raw,const ObservationAssessmentWork& item)noexcept{
        auto& e=*static_cast<Expected*>(raw);++e.sequence;
        assert(item.producer_epoch==7 && item.producer_sequence==e.sequence);
        assert(item.identity==ProcessIdentity({kBoot,"42",1'000'000,4242,4026531840ULL}));
        assert(std::get<ParsedProcessExec>(item.observation).event_id=="event-"+std::to_string(e.sequence));
        assert(item.prepared_boottime_ns==5'000'000+e.sequence);
        const EvidenceArchive::ArchiveRef ref{item.evidence.append_log_offset,item.evidence.archive_generation,item.evidence.length,item.evidence.digest};
        EvidenceArchive::RecordView record{};assert(e.archive->inspect(ref,record)==EvidenceArchive::Status::kOk && record.pins==2);
        size_t bytes{};assert(e.archive->read_into(ref,e.scratch,bytes)==EvidenceArchive::Status::kOk);
        assert(bytes==ref.length && hash_bytes(e.scratch.first(bytes))==ref.digest);
        RetainedState::RevisionView revision{};
        assert(e.state->retained.resolve(item.revision,revision)==RetainedState::Status::kOk);
        assert(revision.resource_key=="/usr/bin/fixture" && revision.evidence.digest==ref.digest);
        assert(revision.evidence.sequence==e.sequence && revision.generation==item.revision.generation);
        if(e.sequence==2)assert(item.revision.generation!=e.previous.generation);
        e.previous=item.revision;return true;
    };
    assert(restored.work.visit_work(check_work,&expected)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk && expected.sequence==2);
    const auto current=restored.graph.get_current_exec(restored.work.next_assessment()->identity);
    assert(current && current->immutable_revision_id=="exec-revision:v2:event-2" && current->revision_time_ns==1'400'000);
    assert(restored.windows.at("cgroup:42").size()==2);
    const auto& reg=restored.registers.begin()->second;
    assert(reg.siblings().size()==2 && reg.conflict_mass()>0 && reg.status()!=EpistemicStatus::RESOLVED);
    bool benign=false,malicious=false;
    for(const auto& claim:reg.siblings()){
        assert(claim.target_entity==current->process_entity_id && claim.dot.sequence==1);
        if(claim.assertion=="BENIGN")benign=claim.dot.replica_id=="fixture-left" && claim.confidence==0.8;
        if(claim.assertion=="MALICIOUS")malicious=claim.dot.replica_id=="fixture-right" && claim.confidence==0.7;
    }
    assert(benign && malicious);
    size_t used{};assert(restored.owners.reconcile_archive(archive,cfg.reconciliation_byte_limit,used)==ReceivingOwners::Status::kOk);
    State wrong(archive);auto changed=cfg;changed.context.model[0]^=1;
    Coordinator refused(changed,wrong.parts(),archive,replay);
    assert(refused.restore(checkpoint,selected,anchor,5'000'200,scratch)==Coordinator::Status::BindingMismatch);
    assert(refused.state()!=RecoveryState::Ready && wrong.work.outstanding_assessments()==0);
    RecoveryBinding next{};next.context=cfg.context;next.checkpoint_generation=2;
    assert(replay.inspect(next.replay)==LocalV2Replay::InspectionStatus::Ok);
    ReceivingCheckpoint::Descriptor refused_descriptor{};
    auto wrong_analytic_boot=cfg;wrong_analytic_boot.analytical.boot_id[0]^=1;
    Coordinator mixed_boot(wrong_analytic_boot,restored.parts(),archive,replay);
    assert(mixed_boot.save(checkpoint,next,5'000'200,selected,refused_descriptor)==Coordinator::Status::Invalid);
    assert(refused_descriptor.generation==0 && checkpoint.validate(selected)==ReceivingCheckpoint::Status::kOk);
    auto rollback=next;--rollback.replay.watermarks[0].sequence;
    assert(coordinator.save(checkpoint,rollback,5'000'200,selected,refused_descriptor)!=Coordinator::Status::Ok);
    assert(refused_descriptor.generation==0);
    auto graph_saved=std::move(restored.graph);
    assert(coordinator.save(checkpoint,next,5'000'200,selected,refused_descriptor)==Coordinator::Status::Inconsistent);
    restored.graph=std::move(graph_saved);
    State missing(archive);Coordinator incomplete(cfg,missing.parts(),archive,replay);
    assert(incomplete.save(checkpoint,next,5'000'200,selected,refused_descriptor)==Coordinator::Status::Inconsistent);
    Buffer valid;valid.bytes.resize(selected.payload_bytes);
    assert(checkpoint.restore(selected,collect,&valid)==ReceivingCheckpoint::Status::kOk);
    std::array<uint64_t,7> offsets{},lengths{};uint64_t at=116;
    for(size_t i=0;i<7;++i){
        for(size_t j=0;j<8;++j)lengths[i]|=uint64_t{valid.bytes[36+i*12+j]}<<(8*j);
        offsets[i]=at;at+=lengths[i];
    }
    assert(at==valid.bytes.size());
    for(int fault=0;fault<2;++fault){
        auto malformed=valid;
        // Bind the intentionally rebuilt checkpoint to its actual generation;
        // refusal must come from the damaged participant, not this outer cut.
        for(size_t j=0;j<8;++j)malformed.bytes[116+104+j]=static_cast<uint8_t>(uint64_t{2}>>(8*j));
        const size_t section=fault==0?6:5;
        if(fault==0)malformed.bytes[offsets[section]+97]^=1;
        else {
            const std::string id="event-1";
            const auto begin=malformed.bytes.begin()+static_cast<ptrdiff_t>(offsets[section]);
            const auto end=begin+static_cast<ptrdiff_t>(lengths[section]-32);
            const auto found=std::search(begin,end,id.begin(),id.end());assert(found!=end);
            *(found+6)='9';
        }
        const auto hash=hash_bytes({malformed.bytes.data()+offsets[section],static_cast<size_t>(lengths[section]-32)});
        std::copy(hash.begin(),hash.end(),malformed.bytes.begin()+static_cast<ptrdiff_t>(offsets[section]+lengths[section]-32));
        ReceivingCheckpoint::Descriptor bad{};
        assert(checkpoint.save(2,0,malformed.bytes.size(),produce,&malformed,selected,bad)==ReceivingCheckpoint::Status::kOk);
        State target(archive);Coordinator c(cfg,target.parts(),archive,replay);
        LocalV2Replay::Snapshot before{},after{};assert(replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        const RecoveryJournalAnchor bad_anchor{0,1,bad.digest};
        assert(c.restore(checkpoint,bad,bad_anchor,5'000'200,scratch)==
            (fault==0?Coordinator::Status::Corrupt:Coordinator::Status::Inconsistent));
        assert(c.state()==RecoveryState::Failed && target.work.outstanding_assessments()==0);
        assert(replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok && before==after);
        size_t owner_scratch{};
        assert(restored.owners.reconcile_archive(archive,cfg.reconciliation_byte_limit,owner_scratch)==ReceivingOwners::Status::kOk);
    }
    for(size_t section=0;section<7;++section){
        auto malformed=valid;malformed.bytes[32+section*12]=0;
        ReceivingCheckpoint::Descriptor bad{};
        assert(checkpoint.save(2,0,malformed.bytes.size(),produce,&malformed,selected,bad)==ReceivingCheckpoint::Status::kOk);
        State target(archive);Coordinator c(cfg,target.parts(),archive,replay);
        const RecoveryJournalAnchor bad_anchor{0,1,bad.digest};
        assert(c.restore(checkpoint,bad,bad_anchor,5'000'200,scratch)!=Coordinator::Status::Ok);
        assert(c.state()!=RecoveryState::Ready && target.work.outstanding_assessments()==0);
        assert(checkpoint.validate(selected)==ReceivingCheckpoint::Status::kOk);
        assert(coordinator.selected_cut(checkpoint,journal)); // Unselected newer bytes are never substituted.
    }
    assert(replay.pending_count()==0 && archive.recovered_pinned_records()==2);
    assert(restored.retained.reclaim(6'000'000)==0);
    assert(coordinator.save(checkpoint,next,5'000'200,selected,refused_descriptor)==Coordinator::Status::Inconsistent);
}
void fresh_cut_requires_real_journal_selection(){
    TempDir dir;const auto cfg=config();LocalV2Replay replay;std::string error;
    assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
    EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});State state(archive);
    ReceivingCheckpoint checkpoint({dir.file("checkpoint"),boot_bytes(),cfg.byte_limit});
    ReceivingJournal journal({dir.file("journal"),boot_bytes(),16,ReceivingJournal::Format::kRecovery});
    Coordinator coordinator(cfg,state.parts(),archive,replay);
    assert(!coordinator.selected_cut(checkpoint,journal));
    RecoveryBinding binding{};binding.context=cfg.context;binding.checkpoint_generation=1;
    assert(replay.inspect(binding.replay)==LocalV2Replay::InspectionStatus::Ok);
    ReceivingCheckpoint::Descriptor selected{};
    assert(coordinator.save(checkpoint,binding,5'000'001,{},selected)==Coordinator::Status::Ok);
    assert(!coordinator.selected_cut(checkpoint,journal));
    struct Selection{ReceivingCheckpoint* checkpoint;ReceivingCheckpoint::Descriptor descriptor;} selection{&checkpoint,selected};
    const auto guard=[](void* raw,uint64_t cut,const ReceivingJournal::Digest& hash)noexcept{
        const auto& s=*static_cast<Selection*>(raw);
        return cut==s.descriptor.journal_cut&&hash==s.descriptor.digest&&s.checkpoint->validate(s.descriptor)==ReceivingCheckpoint::Status::kOk;
    };
    assert(journal.compact(0,selected.digest,guard,&selection)==ReceivingJournal::Status::kOk);
    const auto witness=coordinator.selected_cut(checkpoint,journal);
    assert(witness&&witness->binding().replay.used_domains==0&&!witness->history_incomplete());
    assert(witness->checkpoint()==selected&&journal.next_sequence()==1);
}
std::optional<Coordinator::CommittedCut> select_cut(State& state,LocalV2Replay& replay,
    EvidenceArchive& archive,ReceivingCheckpoint& checkpoint,ReceivingJournal& journal,
    uint64_t now,uint64_t generation=1,
    std::optional<ReceivingCheckpoint::Descriptor> protected_cut={}) {
    const auto cfg=config();Coordinator coordinator(cfg,state.parts(),archive,replay);
    RecoveryBinding binding{};binding.context=cfg.context;binding.checkpoint_generation=generation;
    binding.journal_cut=journal.next_sequence()-1;
    assert(replay.inspect(binding.replay)==LocalV2Replay::InspectionStatus::Ok);
    ReceivingCheckpoint::Descriptor descriptor{};
    assert(coordinator.save(checkpoint,binding,now,protected_cut,descriptor)==Coordinator::Status::Ok);
    struct Selection {ReceivingCheckpoint* storage;ReceivingCheckpoint::Descriptor selected;} selection{&checkpoint,descriptor};
    const auto guard=[](void* raw,uint64_t cut,const ReceivingJournal::Digest& digest)noexcept{
        const auto& s=*static_cast<Selection*>(raw);
        return cut==s.selected.journal_cut&&digest==s.selected.digest&&s.storage->validate(s.selected)==ReceivingCheckpoint::Status::kOk;
    };
    assert(journal.compact(binding.journal_cut,descriptor.digest,guard,&selection)==ReceivingJournal::Status::kOk);
    return coordinator.selected_cut(checkpoint,journal);
}
DurableReceivingParticipant::Config durable_config(){
    DurableReceivingParticipant::Config c{};c.context=config().context;c.admission_policy[0]=3;
    c.verified_ingress_uid=501;return c;
}
void journaled_admission_and_prior_proof(){
    TempDir dir;LocalV2Replay replay;std::string error;
    assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
    EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});State state(archive);
    ReceivingCheckpoint checkpoint({dir.file("checkpoint"),boot_bytes(),config().byte_limit});
    ReceivingJournal journal({dir.file("journal"),boot_bytes(),64,ReceivingJournal::Format::kRecovery});
    ProtoDecoder::TrustedEvidenceKeys keys;const auto first=make_signed_exec(1,keys);
    auto selected=select_cut(state,replay,archive,checkpoint,journal,5'000'001);assert(selected);
    DurableReceivingParticipant durable(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
    assert(durable.status()==AdmissionParticipant::Status::kOk);
    ReceivingStore store(replay,archive,state.retained,keys,durable);ReceivingStore::Receipt receipt{};
    assert(store.receive_observation(first,5'000'002,receipt)==ReceivingStore::Outcome::kAccepted);
    assert(state.work.outstanding_assessments()==1&&state.owners.live_owners()==1);
    EvidenceArchive::RecordView record{};assert(archive.inspect(receipt.evidence,record)==EvidenceArchive::Status::kOk&&record.pins==2);
    const auto first_ref=receipt.evidence;const auto next=journal.next_sequence();
    assert(next==5); // exact opaque key ID fragment, pending, owner, admission commit
    ReceivingJournal::Entry key{},pending{},owner{},commit{};
    assert(journal.read(1,key)==ReceivingJournal::Status::kOk&&key.kind==ReceivingJournal::Kind::kHistoricalKeyFragment);
    assert(journal.read(2,pending)==ReceivingJournal::Status::kOk&&pending.kind==ReceivingJournal::Kind::kAdmissionPending);
    assert(journal.read(3,owner)==ReceivingJournal::Status::kOk&&owner.kind==ReceivingJournal::Kind::kOwnerAcquire);
    assert(journal.read(4,commit)==ReceivingJournal::Status::kOk&&commit.kind==ReceivingJournal::Kind::kAdmissionCommitted);
    assert(key.facts.fragment_length==keys.begin()->first.size());
    assert(std::string(reinterpret_cast<const char*>(key.facts.fragment.data()),key.facts.fragment_length)==keys.begin()->first);
    assert(commit.facts.public_key==keys.begin()->second&&commit.facts.policy==durable_config().admission_policy);
    assert(commit.facts.configuration==config().context.configuration&&commit.facts.model==config().context.model);
    assert(commit.facts.prepared_boottime_ns==5'000'002&&commit.facts.ingress_uid==501);
    assert(owner.owner_id==DurableReceivingParticipant::assessment_id(config().context,receipt.signer_id,7,1,receipt.payload_digest));
    std::vector<uint8_t> identity_bytes;const std::string identity_domain="kargus.local.assessment.v1";
    identity_bytes.insert(identity_bytes.end(),identity_domain.begin(),identity_domain.end());
    identity_bytes.insert(identity_bytes.end(),kBoot,kBoot+36);
    identity_bytes.insert(identity_bytes.end(),receipt.signer_id.begin(),receipt.signer_id.end());
    for(const auto value:std::array<uint64_t,2>{7,1})for(unsigned i=0;i<8;++i)identity_bytes.push_back(static_cast<uint8_t>(value>>(8*i)));
    identity_bytes.insert(identity_bytes.end(),receipt.payload_digest.begin(),receipt.payload_digest.end());
    const auto model=config().context.model;identity_bytes.insert(identity_bytes.end(),model.begin(),model.end());
    assert(owner.owner_id==hash_bytes(identity_bytes));
    auto changed=config().context;changed.model[0]^=1;
    assert(owner.owner_id!=DurableReceivingParticipant::assessment_id(changed,receipt.signer_id,7,1,receipt.payload_digest));
    assert(store.receive_observation(first,5'000'003,receipt)==ReceivingStore::Outcome::kDuplicate);
    assert(journal.next_sequence()==next&&state.work.outstanding_assessments()==1&&archive.live_records()==1);
    const auto enrollment=*keys.begin();keys.clear();
    assert(store.receive_observation(first,5'000'004,receipt)==ReceivingStore::Outcome::kUnauthenticated);
    std::vector<uint8_t> scratch(65536);assert(state.historical.verify_archived(first,enrollment.first));
    keys.emplace(enrollment);assert(store.receive_observation(first,5'000'005,receipt)==ReceivingStore::Outcome::kDuplicate);
    // A recreated participant cannot turn a journal tail into restored graph/work.
    DurableReceivingParticipant unopened(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
    assert(unopened.status()==AdmissionParticipant::Status::kUnknown);
    for(const auto& [modality,sequence]:std::array<std::pair<TestModality,uint64_t>,4>{{
        {TestModality::kConnect,2},{TestModality::kFile,3},{TestModality::kFork,4},{TestModality::kExit,5}}}){
        const auto bytes=make_signed_observation(modality,sequence,keys);
        assert(store.receive_observation(bytes,5'000'005+sequence,receipt)==ReceivingStore::Outcome::kAccepted);
        assert(store.receive_observation(bytes,5'000'006+sequence,receipt)==ReceivingStore::Outcome::kDuplicate);
    }
    assert(state.work.outstanding_assessments()==5&&state.owners.live_owners()==5);
    size_t reconciled{};assert(state.owners.reconcile_archive(archive,1U<<20,reconciled)==ReceivingOwners::Status::kOk);
    assert(archive.inspect(first_ref,record)==EvidenceArchive::Status::kOk&&record.pins==2);
    // Selecting the complete receiving cut permits a new participant; replay alone never does.
    const auto protected_cut=selected->checkpoint();
    selected=select_cut(state,replay,archive,checkpoint,journal,5'000'020,2,protected_cut);assert(selected);
    DurableReceivingParticipant at_cut(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
    assert(at_cut.status()==AdmissionParticipant::Status::kOk);
    ReceivingStore retry(replay,archive,state.retained,keys,at_cut);
    assert(retry.receive_observation(first,5'000'021,receipt)==ReceivingStore::Outcome::kDuplicate);
    assert(state.work.outstanding_assessments()==5);
}
void journal_capacity_refuses_before_replay_and_allows_retry(){
    TempDir dir;LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
    EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});State state(archive);
    ReceivingCheckpoint checkpoint({dir.file("checkpoint"),boot_bytes(),config().byte_limit});
    ReceivingJournal journal({dir.file("journal"),boot_bytes(),8,ReceivingJournal::Format::kRecovery});
    ProtoDecoder::TrustedEvidenceKeys keys;const auto first=make_signed_exec(1,keys),second=make_signed_exec(2,keys),third=make_signed_exec(3,keys);
    auto selected=select_cut(state,replay,archive,checkpoint,journal,5'000'001);assert(selected);
    DurableReceivingParticipant durable(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
    ReceivingStore store(replay,archive,state.retained,keys,durable);ReceivingStore::Receipt receipt{};
    assert(store.receive_observation(first,5'000'002,receipt)==ReceivingStore::Outcome::kAccepted);
    assert(store.receive_observation(second,5'000'003,receipt)==ReceivingStore::Outcome::kAccepted);
    LocalV2Replay::Snapshot before{},after{};assert(replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    const auto records=journal.next_sequence();
    assert(store.receive_observation(third,5'000'004,receipt)==ReceivingStore::Outcome::kResourceLimit);
    assert(replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&after.watermarks==before.watermarks);
    assert(journal.next_sequence()==records&&state.work.outstanding_assessments()==2&&state.owners.live_owners()==2&&archive.live_records()==2);
    const auto protected_cut=selected->checkpoint();
    selected=select_cut(state,replay,archive,checkpoint,journal,5'000'005,2,protected_cut);assert(selected);
    assert(store.receive_observation(third,5'000'006,receipt)==ReceivingStore::Outcome::kAccepted);
    assert(state.work.outstanding_assessments()==3&&state.owners.live_owners()==3);
    const auto third_revision=receipt.revision;
    State restored(archive);Coordinator coordinator(config(),restored.parts(),archive,replay);std::vector<uint8_t> scratch(65536);
    assert(coordinator.restore_with_admission_tail(checkpoint,selected->checkpoint(),journal,5'000'007,scratch)==Coordinator::Status::Ok);
    assert(restored.work.outstanding_assessments()==3&&restored.retained.live_lifetimes()==1&&restored.retained.live_revisions()==3);
    size_t seen{};const auto visit=[](void* raw,const ObservationAssessmentWork& item)noexcept{
        auto& count=*static_cast<size_t*>(raw);assert(item.producer_sequence==++count);return true;
    };
    assert(restored.work.visit_work(visit,&seen)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk&&seen==3);
    const auto identity=restored.work.next_assessment()->identity;const auto current=restored.graph.get_current_exec(identity);
    assert(current&&current->immutable_revision_id=="exec-revision:v2:event-3");RetainedState::RevisionView revision{};
    assert(restored.retained.resolve(third_revision,revision)==RetainedState::Status::kOk&&revision.evidence.sequence==3);

}
void cancelled_preparation_and_changed_key_refusal(){
    TempDir dir;LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
    EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});State state(archive);
    ReceivingCheckpoint checkpoint({dir.file("checkpoint"),boot_bytes(),config().byte_limit});
    ReceivingJournal journal({dir.file("journal"),boot_bytes(),64,ReceivingJournal::Format::kRecovery});
    ProtoDecoder::TrustedEvidenceKeys keys;const std::string opaque_key(32,'a');
    const auto bytes=make_signed_observation(TestModality::kFile,1,keys,1'000'000,1'050'000,4343,7,9,opaque_key);
    auto selected=select_cut(state,replay,archive,checkpoint,journal,5'000'001);assert(selected);
    DurableReceivingParticipant durable(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
    auto verified=ProtoDecoder::parse_and_verify_evidence_object(bytes.data(),bytes.size(),keys);assert(verified);
    EvidenceArchive::Reservation ar{};assert(archive.prepare(bytes,1'100'000,ar)==EvidenceArchive::Status::kOk);
    EvidenceArchive::ArchiveRef ref{};assert(archive.describe_pending(ar,ref)==EvidenceArchive::Status::kOk);
    RetainedState::EvidenceRef evidence{};evidence.append_log_offset=ref.absolute_offset;evidence.archive_generation=ref.generation;
    evidence.length=ref.length;evidence.digest=ref.digest;evidence.producer_epoch=7;evidence.sequence=1;
    AdmissionParticipant::Reservation reservation{};
    LocalV2Replay::Snapshot before{},after{};assert(replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    assert(durable.prepare_observation(*verified,evidence,5'000'002,reservation)==AdmissionParticipant::Status::kOk);
    durable.cancel_exec(reservation);assert(archive.cancel(ar)==EvidenceArchive::Status::kOk);
    assert(durable.status()==AdmissionParticipant::Status::kOk&&state.owners.live_owners()==0&&state.work.outstanding_assessments()==0);
    assert(replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&after==before);
    std::string reconstructed;
    for(uint64_t i=1;i<=1;++i){ReceivingJournal::Entry entry{};assert(journal.read(i,entry)==ReceivingJournal::Status::kOk);
        assert(entry.kind==ReceivingJournal::Kind::kHistoricalKeyFragment&&entry.facts.key_id_bytes==opaque_key.size());
        assert(entry.facts.fragment_offset==reconstructed.size());
        reconstructed.append(reinterpret_cast<const char*>(entry.facts.fragment.data()),entry.facts.fragment_length);
    }
    assert(reconstructed==opaque_key);ReceivingJournal::Entry terminal{};
    assert(journal.read(3,terminal)==ReceivingJournal::Status::kOk&&terminal.kind==ReceivingJournal::Kind::kAdmissionCancelled);
    {
        State cancelled(archive);Coordinator coordinator(config(),cancelled.parts(),archive,replay);std::vector<uint8_t> scratch(65536);
        assert(coordinator.restore_with_admission_tail(checkpoint,selected->checkpoint(),journal,5'000'002,scratch)==Coordinator::Status::Ok);
        assert(cancelled.work.outstanding_assessments()==0&&cancelled.owners.live_owners()==0&&cancelled.historical.size()==1);
        assert(replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&after==before&&archive.live_records()==0);
    }
    ReceivingStore store(replay,archive,state.retained,keys,durable);ReceivingStore::Receipt receipt{};
    assert(store.receive_observation(bytes,5'000'003,receipt)==ReceivingStore::Outcome::kAccepted);
    assert(store.receive_observation(bytes,5'000'004,receipt)==ReceivingStore::Outcome::kDuplicate);
    ProtoDecoder::TrustedEvidenceKeys unsupported_keys;
    const auto unsupported=make_signed_observation(TestModality::kFile,2,unsupported_keys,1'000'000,1'050'000,4343,7,9,std::string(271,'a'));
    assert(!ProtoDecoder::parse_and_verify_evidence_object(unsupported.data(),unsupported.size(),unsupported_keys));
    const auto old_keys=keys;ProtoDecoder::TrustedEvidenceKeys changed;
    const auto conflicting=make_signed_observation(TestModality::kFile,2,changed,1'000'000,1'050'000,4343,7,8,opaque_key);
    keys=changed;assert(replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);const auto journal_before=journal.next_sequence();
    assert(store.receive_observation(conflicting,5'000'005,receipt)==ReceivingStore::Outcome::kIncomplete);
    assert(replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&after.watermarks==before.watermarks);
    assert(journal.next_sequence()==journal_before&&state.work.outstanding_assessments()==1);
    HistoricalVerificationCatalog::View saved{};assert(state.historical.find(opaque_key,saved)&&saved.public_key==old_keys.begin()->second);
    keys=old_keys;const auto fresh=make_signed_observation(TestModality::kFile,2,keys,1'000'000,1'050'000,4343,7,9,opaque_key);
    assert(store.receive_observation(fresh,5'000'006,receipt)==ReceivingStore::Outcome::kAccepted);
    State restored(archive);Coordinator coordinator(config(),restored.parts(),archive,replay);std::vector<uint8_t> scratch(65536);
    assert(coordinator.restore_with_admission_tail(checkpoint,selected->checkpoint(),journal,5'000'007,scratch)==Coordinator::Status::Ok);
    assert(restored.work.outstanding_assessments()==2&&restored.owners.live_owners()==2);
}

void admission_tail_survives_process_exit_and_sigkill(){
    for(const bool kill_process:std::array<bool,2>{false,true})for(const bool populated_cut:std::array<bool,2>{false,true}){
        TempDir dir;struct Expected{ReceivingCheckpoint::Descriptor selected;std::array<ReceivingStore::Receipt,5> receipts;};
        static_assert(std::is_trivially_copyable_v<Expected>);int pipefd[2]{};assert(::pipe(pipefd)==0);
        const auto child=::fork();assert(child>=0);
        if(child==0){
            ::close(pipefd[0]);Expected expected{};
            {
                LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
                EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});State state(archive);
                ReceivingCheckpoint checkpoint({dir.file("checkpoint"),boot_bytes(),config().byte_limit});
                ReceivingJournal journal({dir.file("journal"),boot_bytes(),64,ReceivingJournal::Format::kRecovery});
                ProtoDecoder::TrustedEvidenceKeys keys;auto selected=select_cut(state,replay,archive,checkpoint,journal,5'000'001);assert(selected);
                DurableReceivingParticipant durable(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
                ReceivingStore store(replay,archive,state.retained,keys,durable);
                const std::array<TestModality,5> modalities{TestModality::kExec,TestModality::kConnect,TestModality::kFile,TestModality::kFork,TestModality::kExit};
                for(size_t i=0;i<modalities.size();++i){const auto bytes=make_signed_observation(modalities[i],i+1,keys);
                    assert(store.receive_observation(bytes,5'000'002+i,expected.receipts[i])==ReceivingStore::Outcome::kAccepted);
                    if(populated_cut&&i==0){const auto protected_cut=selected->checkpoint();
                        selected=select_cut(state,replay,archive,checkpoint,journal,5'000'002,2,protected_cut);assert(selected);}
                }
                expected.selected=selected->checkpoint();
                assert(::write(pipefd[1],&expected,sizeof(expected))==static_cast<ssize_t>(sizeof(expected)));
                if(kill_process){::raise(SIGKILL);::_exit(99);}
            }
            ::_exit(0);
        }
        ::close(pipefd[1]);Expected expected{};size_t read_bytes{};
        while(read_bytes<sizeof(expected)){const auto n=::read(pipefd[0],reinterpret_cast<uint8_t*>(&expected)+read_bytes,sizeof(expected)-read_bytes);assert(n>0);read_bytes+=static_cast<size_t>(n);}
        ::close(pipefd[0]);int status{};assert(::waitpid(child,&status,0)==child);
        assert(kill_process?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):(WIFEXITED(status)&&WEXITSTATUS(status)==0));
        LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,20'000'000,error));
        LocalV2Replay::Snapshot before{},after{};assert(replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});assert(archive.recovered_pinned_records()==5);
        ReceivingCheckpoint checkpoint({dir.file("checkpoint"),boot_bytes(),config().byte_limit});
        ReceivingJournal journal({dir.file("journal"),boot_bytes(),64,ReceivingJournal::Format::kRecovery});
        std::vector<uint8_t> scratch(65536);State restored(archive);Coordinator coordinator(config(),restored.parts(),archive,replay);
        assert(coordinator.restore_with_admission_tail(checkpoint,expected.selected,journal,20'000'000,scratch)==Coordinator::Status::Ok);
        assert(coordinator.state()==RecoveryState::Ready&&restored.work.outstanding_assessments()==5&&restored.owners.live_owners()==5);
        assert(replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&after==before);
        struct Verify{const Expected* expected;EvidenceArchive* archive;size_t seen{};} verify{&expected,&archive};
        const auto visit=[](void* raw,const ObservationAssessmentWork& work)noexcept{
            auto& v=*static_cast<Verify*>(raw);assert(v.seen<5);const auto& r=v.expected->receipts[v.seen];
            assert(work.producer_epoch==7&&work.producer_sequence==v.seen+1&&work.prepared_boottime_ns==5'000'002+v.seen);
            assert(work.evidence.append_log_offset==r.evidence.absolute_offset&&work.evidence.archive_generation==r.evidence.generation);
            assert(work.evidence.digest==r.evidence.digest&&work.revision.slot==r.revision.slot&&work.revision.generation==r.revision.generation);
            EvidenceArchive::RecordView record{};assert(v.archive->inspect(r.evidence,record)==EvidenceArchive::Status::kOk);
            assert(record.pins==(v.seen==0?2U:1U));++v.seen;return true;
        };
        assert(restored.work.visit_work(visit,&verify)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk&&verify.seen==5);
        // Current trust is intentionally absent during historical recovery.
        ProtoDecoder::TrustedEvidenceKeys keys;auto selected=select_cut(restored,replay,archive,checkpoint,journal,20'000'001,
            expected.selected.generation+1,expected.selected);assert(selected);
        DurableReceivingParticipant durable(durable_config(),restored.work,restored.owners,restored.historical,journal,replay,keys,selected);
        assert(durable.status()==AdmissionParticipant::Status::kOk);ReceivingStore store(replay,archive,restored.retained,keys,durable);
        ProtoDecoder::TrustedEvidenceKeys original;const auto retry=make_signed_exec(1,original);ReceivingStore::Receipt receipt{};
        assert(store.receive_observation(retry,20'000'002,receipt)==ReceivingStore::Outcome::kUnauthenticated);
        keys=original;assert(store.receive_observation(retry,20'000'003,receipt)==ReceivingStore::Outcome::kDuplicate);
        assert(restored.work.outstanding_assessments()==5);
        const auto fresh=make_signed_observation(TestModality::kExec,6,keys,21'650'000,21'650'001,4343,7,9,{},20'000'000);
        assert(store.receive_observation(fresh,25'000'000,receipt)==ReceivingStore::Outcome::kAccepted);
        assert(restored.work.outstanding_assessments()==6);
        if(kill_process&&populated_cut){
            State again(archive);Coordinator second(config(),again.parts(),archive,replay);
            assert(second.restore_with_admission_tail(checkpoint,selected->checkpoint(),journal,25'000'001,scratch)==Coordinator::Status::Ok);
            assert(again.retained.live_lifetimes()==3&&again.retained.live_revisions()==2&&again.work.outstanding_assessments()==6);
            RetainedState::RevisionView old_revision{},new_revision{};
            assert(again.retained.resolve(expected.receipts[0].revision,old_revision)==RetainedState::Status::kOk);
            assert(again.retained.resolve(receipt.revision,new_revision)==RetainedState::Status::kOk);
            assert(old_revision.anchor.host_pid==new_revision.anchor.host_pid&&old_revision.anchor.birth_boottime_ns==1'000'000);
            assert(new_revision.anchor.birth_boottime_ns==21'650'000&&old_revision.anchor!=new_revision.anchor);
        }

    }
}

void admission_tail_faults_never_publish_or_change_pins(){
    TempDir dir;LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
    EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});State original(archive);
    ReceivingCheckpoint checkpoint({dir.file("checkpoint"),boot_bytes(),config().byte_limit});
    ReceivingJournal journal({dir.file("journal"),boot_bytes(),64,ReceivingJournal::Format::kRecovery});
    ProtoDecoder::TrustedEvidenceKeys keys;const auto first=make_signed_exec(1,keys);
    auto selected=select_cut(original,replay,archive,checkpoint,journal,5'000'001);assert(selected);
    DurableReceivingParticipant durable(durable_config(),original.work,original.owners,original.historical,journal,replay,keys,selected);
    ReceivingStore store(replay,archive,original.retained,keys,durable);ReceivingStore::Receipt receipt{};
    assert(store.receive_observation(first,5'000'002,receipt)==ReceivingStore::Outcome::kAccepted);
    const auto evidence=receipt.evidence;ReceivingJournal::Entry last{};
    assert(journal.read(journal.next_sequence()-1,last)==ReceivingJournal::Status::kOk);
    const auto check=[&](ReceivingJournal& candidate,LocalV2Replay& replay_source,Coordinator::Status expected){
        State target(archive);Coordinator coordinator(config(),target.parts(),archive,replay_source);
        LocalV2Replay::Snapshot before{},after{};assert(replay_source.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        std::vector<uint8_t> scratch(65536);
        const auto actual=coordinator.restore_with_admission_tail(checkpoint,selected->checkpoint(),candidate,20'000'000,scratch);
        if(actual!=expected)std::cerr<<"restore fault actual="<<static_cast<int>(actual)<<" expected="<<static_cast<int>(expected)<<"\n";
        assert(actual==expected);
        assert(coordinator.state()!=RecoveryState::Ready&&target.work.outstanding_assessments()==0);
        assert(replay_source.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
        EvidenceArchive::RecordView record{};assert(archive.inspect(evidence,record)==EvidenceArchive::Status::kOk&&record.pins==2);
    };
    for(const auto kind:std::array<ReceivingJournal::Kind,3>{ReceivingJournal::Kind::kAdmissionUnknown,
        ReceivingJournal::Kind::kAdmissionPending,ReceivingJournal::Kind::kAdmissionCommitted}){
        const auto path=dir.file(("journal-"+std::to_string(static_cast<int>(kind))).c_str());
        std::filesystem::copy_file(dir.file("journal"),path);
        ReceivingJournal candidate({path,boot_bytes(),64,ReceivingJournal::Format::kRecovery});
        auto row=last;row.transaction=candidate.next_sequence();row.revision={};
        row.producer_sequence=2;row.payload_digest[0]^=1;
        ReceivingJournal::Reservation reservation{};assert(candidate.reserve(3,reservation)==ReceivingJournal::Status::kOk);uint64_t sequence{};
        if(kind==ReceivingJournal::Kind::kAdmissionCommitted){
            row.kind=ReceivingJournal::Kind::kAdmissionPending;assert(candidate.append(reservation,row,sequence)==ReceivingJournal::Status::kOk);
        }
        row.kind=kind;assert(candidate.append(reservation,row,sequence)==ReceivingJournal::Status::kOk);
        assert(candidate.cancel(reservation)==ReceivingJournal::Status::kOk);
        check(candidate,replay,kind==ReceivingJournal::Kind::kAdmissionCommitted?Coordinator::Status::Corrupt:Coordinator::Status::Unknown);
    }
    // Valid checksums with a stale revision still cannot redirect history.
    ReceivingJournal stale({dir.file("stale"),boot_bytes(),64,ReceivingJournal::Format::kRecovery});
    struct Selection{ReceivingCheckpoint* checkpoint;ReceivingCheckpoint::Descriptor selected;} selection{&checkpoint,selected->checkpoint()};
    const auto guard=[](void* raw,uint64_t cut,const ReceivingJournal::Digest& hash)noexcept{
        const auto& s=*static_cast<Selection*>(raw);return cut==s.selected.journal_cut&&hash==s.selected.digest&&s.checkpoint->validate(s.selected)==ReceivingCheckpoint::Status::kOk;
    };
    assert(stale.compact(0,selection.selected.digest,guard,&selection)==ReceivingJournal::Status::kOk);
    ReceivingJournal::Reservation reservation{};assert(stale.reserve(5,reservation)==ReceivingJournal::Status::kOk);
    for(uint64_t i=journal.first_sequence();i<journal.next_sequence();++i){ReceivingJournal::Entry row{};assert(journal.read(i,row)==ReceivingJournal::Status::kOk);
        if(row.kind==ReceivingJournal::Kind::kOwnerAcquire||row.kind==ReceivingJournal::Kind::kAdmissionCommitted)++row.revision.generation;
        uint64_t sequence{};assert(stale.append(reservation,row,sequence)==ReceivingJournal::Status::kOk);
    }
    assert(stale.cancel(reservation)==ReceivingJournal::Status::kOk);check(stale,replay,Coordinator::Status::Inconsistent);
    // Replay progress without a corresponding committed admission is refused.
    std::filesystem::copy_file(dir.file("replay"),dir.file("extra-replay"));LocalV2Replay extra;
    assert(extra.open(dir.file("extra-replay"),kBoot,20'000'000,error));auto payload=last.payload_digest;payload[0]^=1;
    const auto prepared=extra.prepare(last.signer,kBoot,7,2,payload,20'000'000);assert(prepared.ticket&&extra.commit(*prepared.ticket));
    check(journal,extra,Coordinator::Status::Inconsistent);
    // A prepared replay record is never promoted by the recovery path.
    std::filesystem::copy_file(dir.file("replay"),dir.file("pending-replay"));LocalV2Replay pending;
    assert(pending.open(dir.file("pending-replay"),kBoot,20'000'000,error));
    assert(pending.prepare(last.signer,kBoot,7,2,payload,20'000'000).status==LocalV2Replay::Status::Prepared);
    check(journal,pending,Coordinator::Status::Unknown);
}

struct CompletionFixture {
    TempDir dir;
    LocalV2Replay replay;
    EvidenceArchive archive{EvidenceArchive::Config{dir.file("archive"),1U<<20,128,65536}};
    State state{archive};
    ReceivingCheckpoint checkpoint{ReceivingCheckpoint::Config{dir.file("checkpoint"),boot_bytes(),config().byte_limit}};
    ReceivingJournal journal;
    ProtoDecoder::TrustedEvidenceKeys keys;
    std::optional<Coordinator::CommittedCut> selected;
    std::unique_ptr<DurableReceivingParticipant> durable;
    std::unique_ptr<ReceivingStore> receiving;
    explicit CompletionFixture(uint32_t capacity=256,ReceivingOwners::Config owner_cfg=owners_config(),RetainedState::Config retained_cfg=retained_config())
        :state(archive,owner_cfg,retained_cfg),journal({dir.file("journal"),boot_bytes(),capacity,ReceivingJournal::Format::kRecovery}){
        std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
        selected=select_cut(state,replay,archive,checkpoint,journal,5'000'000);assert(selected);
        durable=std::make_unique<DurableReceivingParticipant>(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
        receiving=std::make_unique<ReceivingStore>(replay,archive,state.retained,keys,*durable);
    }
    AssessmentRecord::Value admit(uint64_t sequence,uint64_t analytical_cut,uint64_t now_override=0){
        const auto frame=make_signed_exec(sequence,keys);ReceivingStore::Receipt receipt{};const auto now=now_override?now_override:(5'000'000+sequence*100);
        const auto outcome=receiving->receive_exec(frame,now,receipt);
        if(outcome!=ReceivingStore::Outcome::kAccepted)std::cerr<<"fixture_admission_sequence="<<sequence<<" outcome="<<static_cast<unsigned>(outcome)
            <<" owned_work="<<state.work.outstanding_assessments()<<" owners="<<state.owners.live_owners()<<" journal_next="<<journal.next_sequence()<<"\n";
        assert(outcome==ReceivingStore::Outcome::kAccepted);
        AssessmentRecord::Value v;v.identity.context=config().context;v.identity.signer=receipt.signer_id;v.identity.payload=receipt.payload_digest;
        v.identity.epoch=receipt.producer_epoch;v.identity.sequence=sequence;v.identity.evaluation_boottime_ns=now;
        v.identity.archive=receipt.evidence;v.identity.revision=receipt.revision;
        const auto& cp=selected->checkpoint();v.input.base_checkpoint={cp.generation,cp.journal_cut,cp.digest};
        v.input.graph_admission_cut=journal.next_sequence()-1;v.input.analytical_completion_cut=analytical_cut;
        v.process_entity=state.graph.get_current_exec(state.work.next_assessment()->identity)->process_entity_id;
        // Synthetic declared output for the storage boundary; this is not an
        // assertion that B0 evaluation or canonical publication has occurred.
        v.kind=AssessmentRecord::Kind::NoRule;return v;
    }
};
AssessmentRecord::Limits completion_limits(){return {65536,4,100,4096};}
void queued_completion_preserves_original_input(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536);
    AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
    const auto first=f.admit(1,0),second=f.admit(2,0);
    AssessmentCompletionLog::Receipt one{},two{};
    assert(log.store(first,5'000'250,one)==AssessmentCompletionLog::Status::Ok);
    // Admission 2 preceded completion 1. Replacing its input with completion 1
    // would introduce analytical information unavailable at original admission.
    assert(log.store(second,5'000'260,two)==AssessmentCompletionLog::Status::Ok);
    assert(two.commit_journal_sequence>one.commit_journal_sequence&&log.stored_count()==2);
    AssessmentCompletionLog reopened(f.journal,*f.selected,completion_limits(),scratch);
    assert(reopened.status()==AssessmentCompletionLog::Status::Ok&&reopened.stored_count()==2);
    size_t seen{};const auto check=[](void* raw,const AssessmentRecord::Value& v,const AssessmentCompletionLog::Receipt&){
        assert(v.identity.sequence==++*static_cast<size_t*>(raw)&&v.input.analytical_completion_cut==0);return true;
    };
    assert(reopened.visit_stored(check,&seen)==AssessmentCompletionLog::Status::Ok&&seen==2);
    const auto third=f.admit(3,two.commit_journal_sequence);auto forged=third;forged.input.analytical_completion_cut=one.commit_journal_sequence;
    const auto before=f.journal.next_sequence();AssessmentCompletionLog::Receipt out{};
    assert(reopened.store(forged,5'000'550,out)==AssessmentCompletionLog::Status::Invalid&&f.journal.next_sequence()==before);
    assert(reopened.store(third,5'000'550,out)==AssessmentCompletionLog::Status::Ok);
    assert(f.state.work.outstanding_assessments()==3&&f.state.owners.live_owners()==3);
    // Fixture geometry comes from this actual canonical frame and the existing
    // 32 work slots: four admission rows plus fragments and one result commit.
    uint64_t encoded{};assert(AssessmentRecord::encoded_size(first,completion_limits(),encoded)==AssessmentRecord::Status::Ok);
    const auto rows=RuntimeReceivingParticipant::kWorkSlots*(4+(encoded+ReceivingJournal::kKeyFragmentBytes-1)/ReceivingJournal::kKeyFragmentBytes+1);
    auto owner_bounds=owners_config();owner_bounds.owner_capacity=RuntimeReceivingParticipant::kWorkSlots;
    owner_bounds.revision_claim_capacity=RuntimeReceivingParticipant::kWorkSlots;
    owner_bounds.detached_claim_capacity=RuntimeReceivingParticipant::kWorkSlots;
    auto retained_bounds=retained_config();retained_bounds.revision_capacity=RuntimeReceivingParticipant::kWorkSlots;
    // The older small fixture intentionally refuses after eight owners. This
    // case provisions exactly the existing work window, not a production lift.
    CompletionFixture full(static_cast<uint32_t>(rows),owner_bounds,retained_bounds);std::vector<uint8_t> full_scratch(65536);
    AssessmentCompletionLog window(full.journal,*full.selected,completion_limits(),full_scratch);
    std::vector<AssessmentRecord::Value> inputs;
    for(size_t n=1;n<=RuntimeReceivingParticipant::kWorkSlots;++n){
        inputs.push_back(full.admit(n,0));uint64_t actual{};
        assert(AssessmentRecord::encoded_size(inputs.back(),completion_limits(),actual)==AssessmentRecord::Status::Ok&&actual==encoded);
    }
    assert(full.state.work.outstanding_assessments()==RuntimeReceivingParticipant::kWorkSlots);
    AssessmentCompletionLog reload_pending(full.journal,*full.selected,completion_limits(),full_scratch);
    assert(reload_pending.status()==AssessmentCompletionLog::Status::Ok&&reload_pending.stored_count()==0);
    for(size_t n=0;n<inputs.size();++n){
        assert(reload_pending.store(inputs[n],5'004'000+n,out)==AssessmentCompletionLog::Status::Ok);
    }
    assert(reload_pending.stored_count()==inputs.size());
    const auto chain=reload_pending.context_digest();
    ReceivingCheckpoint prefix({full.dir.file("completion-prefix"),boot_bytes(),1U<<20});ReceivingCheckpoint::Descriptor saved{};
    assert(reload_pending.save_checkpoint(prefix,2,5'005'000,{},saved)==AssessmentCompletionLog::Status::Ok);
    const auto old=full.selected->checkpoint();
    full.selected=select_cut(full.state,full.replay,full.archive,full.checkpoint,full.journal,5'005'000,2,old);assert(full.selected);
    AssessmentCompletionLog compacted(full.journal,*full.selected,completion_limits(),full_scratch,prefix,saved);
    assert(compacted.status()==AssessmentCompletionLog::Status::Ok&&compacted.stored_count()==inputs.size()&&compacted.context_digest()==chain);
    seen=0;assert(compacted.visit_stored(check,&seen)==AssessmentCompletionLog::Status::Ok&&seen==inputs.size());
    assert(full.state.work.outstanding_assessments()==RuntimeReceivingParticipant::kWorkSlots);
    std::cout<<"completion_input_slots="<<RuntimeReceivingParticipant::kWorkSlots<<" metadata_bytes="<<compacted.allocated_metadata_bytes()<<"\n";
}
void queued_completed_results_restore_before_unfinished_work(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);
    AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),result_scratch);
    const auto first=f.admit(1,0),second=f.admit(2,0);AssessmentCompletionLog::Receipt receipt{};
    assert(log.store(first,5'000'250,receipt)==AssessmentCompletionLog::Status::Ok);const auto first_receipt=receipt;
    assert(log.store(second,5'000'260,receipt)==AssessmentCompletionLog::Status::Ok);
    const auto third=f.admit(3,receipt.commit_journal_sequence);
    AssessmentPublication publication(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
    AssessmentPublication::Reservation prepared{};
    assert(publication.prepare_stored(*f.state.work.next_assessment(),first,log,first_receipt,prepared)==AssessmentPublication::Status::Ok);
    assert(publication.commit(prepared,log,first_receipt)==AssessmentPublication::Status::Ok);
    const ObservationAssessmentWork* second_work=nullptr;
    const auto find=[](void* raw,const ObservationAssessmentWork& work)noexcept{
        if(work.producer_sequence==2){*static_cast<const ObservationAssessmentWork**>(raw)=&work;}return true;
    };
    assert(f.state.work.visit_work(find,&second_work)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk&&second_work);
    assert(publication.prepare(*second_work,second,prepared)==AssessmentPublication::Status::Conflict);
    auto forged=receipt;forged.record_digest[0]^=1;
    assert(publication.prepare_stored(*second_work,second,log,forged,prepared)==AssessmentPublication::Status::Invalid);
    assert(publication.prepare_stored(*second_work,second,log,receipt,prepared)==AssessmentPublication::Status::Ok);
    assert(publication.commit(prepared,log,receipt)==AssessmentPublication::Status::Ok);
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'600,
        scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    assert(coordinator.restored_assessment_count()==2&&restored.work.outstanding_assessments()==3);
    const auto* pending=coordinator.next_unfinished_assessment();assert(pending&&pending->producer_sequence==3&&pending->prepared_boottime_ns==third.identity.evaluation_boottime_ns);
    const auto& window=restored.windows.at("cgroup:42");assert(window.size()==2&&window[0].evidence_id=="event-1"&&window[1].evidence_id=="event-2");
    assert(f.state.windows.at("cgroup:42").size()==window.size()&&publication.last_published_sequence()==receipt.commit_journal_sequence);
    assert(restored.registers.at(first.process_entity).siblings().empty()); // NoRule never manufactures a benign claim.
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
    for(const auto& value:{first,second,third}){EvidenceArchive::RecordView view{};
        assert(f.archive.inspect(value.identity.archive,view)==EvidenceArchive::Status::kOk&&view.pins==2);
    }
    // Exact retries confirm storage without republishing or scheduling again.
    AssessmentCompletionLog reopened(f.journal,*f.selected,completion_limits(),result_scratch);
    const auto next=f.journal.next_sequence();
    assert(reopened.store(second,5'000'650,receipt)==AssessmentCompletionLog::Status::AlreadyStored&&f.journal.next_sequence()==next);
    assert(coordinator.next_unfinished_assessment()==pending&&restored.windows.at("cgroup:42").size()==2);
}
std::vector<uint8_t> analytical_bytes(const LocalAnalyticalCheckpoint::WindowMap&,const LocalAnalyticalCheckpoint::RegisterMap&,uint64_t);
void unfinished_input_excludes_later_completed_results(){
    static_assert(!std::is_default_constructible_v<Coordinator::AssessmentInput>);
    static_assert(!std::is_copy_constructible_v<Coordinator::AssessmentInput>);
    for(bool rotated:{false,true}){
        CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);
        auto log=std::make_unique<AssessmentCompletionLog>(f.journal,*f.selected,completion_limits(),result_scratch);
        auto publication=std::make_unique<AssessmentPublication>(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
        auto first=f.admit(1,0);std::optional<AssessmentRecord::Value> second;
        if(!rotated)second=f.admit(2,0);
        first.kind=AssessmentRecord::Kind::RuleResults;ActionProposalObject result;
        result.rule_id="original-input-rule";result.target_entity_id=first.process_entity;result.proposal_time_ns=first.identity.evaluation_boottime_ns;
        result.estimated_security_benefit=.7;result.supporting_evidence_ids={"event-1"};first.results.push_back(result);
        AssessmentPublication::Reservation prepared{};AssessmentCompletionLog::Receipt one{},two{};
        assert(publication->prepare(*f.state.work.next_assessment(),first,prepared)==AssessmentPublication::Status::Ok);
        first=*publication->prepared_value(prepared);assert(log->store(first,rotated?5'000'150:5'000'250,one)==AssessmentCompletionLog::Status::Ok);
        assert(publication->commit(prepared,*log,one)==AssessmentPublication::Status::Ok);
        ReceivingCheckpoint prefix({f.dir.file("original-input-prefix"),boot_bytes(),1U<<20});
        if(rotated){
            Coordinator source(config(),f.state.parts(),f.archive,f.replay);RecoveryBinding binding{};binding.context=config().context;
            binding.checkpoint_generation=2;binding.journal_cut=f.journal.next_sequence()-1;
            assert(f.replay.inspect(binding.replay)==LocalV2Replay::InspectionStatus::Ok);ReceivingCheckpoint::Descriptor selected{};
            assert(source.save_with_assessments(f.checkpoint,binding,5'000'160,f.selected->checkpoint(),*log,*publication,prefix,{},selected)==Coordinator::Status::Ok);
            struct Guard{Coordinator* source;ReceivingCheckpoint* core;ReceivingCheckpoint* prefix;ReceivingCheckpoint::Descriptor selected;};
            Guard guard{&source,&f.checkpoint,&prefix,selected};
            const auto select=[](void* raw,uint64_t cut,const ReceivingJournal::Digest& digest)noexcept{
                auto& g=*static_cast<Guard*>(raw);return cut==g.selected.journal_cut&&digest==g.selected.digest&&g.source->validates_assessment_checkpoint(*g.core,*g.prefix,g.selected);
            };
            assert(f.journal.compact(selected.journal_cut,selected.digest,select,&guard)==ReceivingJournal::Status::kOk);
            f.selected=source.selected_cut(f.checkpoint,f.journal);const auto resume=source.assessment_cut(f.checkpoint,prefix,f.journal);assert(f.selected&&resume);
            log=std::make_unique<AssessmentCompletionLog>(f.journal,*f.selected,completion_limits(),result_scratch,prefix,resume->prefix(),5'000'160);
            publication=std::make_unique<AssessmentPublication>(config().context,*f.selected,*resume,config().analytical,f.state.windows,f.state.registers);
            assert(log->status()==AssessmentCompletionLog::Status::Ok&&publication->status()==AssessmentPublication::Status::Ok);
            second=f.admit(2,one.commit_journal_sequence);
        }
        const auto third=f.admit(3,one.commit_journal_sequence);
        AssessmentRecord::InputContext inspected{};
        assert(log->inspect_input(second->identity,inspected)==AssessmentCompletionLog::Status::Ok);
        assert(inspected.graph_admission_cut==second->input.graph_admission_cut&&inspected.analytical_completion_cut==(rotated?one.commit_journal_sequence:0));
        auto forged_identity=second->identity;++forged_identity.archive.generation;const auto unchanged=inspected;
        assert(log->inspect_input(forged_identity,inspected)==AssessmentCompletionLog::Status::Invalid);
        assert(inspected.graph_admission_cut==unchanged.graph_admission_cut&&inspected.analytical_completion_cut==unchanged.analytical_completion_cut);
        second->kind=AssessmentRecord::Kind::RuleResults;result.proposal_time_ns=second->identity.evaluation_boottime_ns;
        result.estimated_security_benefit=.2;result.supporting_evidence_ids={"event-2"};second->results.push_back(result);
        assert(log->store(*second,5'000'350,two)==AssessmentCompletionLog::Status::Ok);
        State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
        const auto recovered=rotated?coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'600,scratch,completion_limits(),result_scratch,prefix):
            coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'600,scratch,completion_limits(),result_scratch);
        assert(recovered==Coordinator::Status::Ok&&coordinator.restored_assessment_count()==2);
        const auto* pending=coordinator.next_unfinished_assessment();assert(pending&&pending->producer_sequence==3);
        const auto current_bytes=analytical_bytes(restored.windows,restored.registers,6'000'000);
        assert(restored.windows.at("cgroup:42").size()==2&&restored.registers.at(first.process_entity).siblings()[0].dot.sequence==2);
        LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        std::unique_ptr<Coordinator::AssessmentInput> view;
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*pending,scratch,completion_limits(),result_scratch,view,rotated?&prefix:nullptr)==Coordinator::Status::Ok);
        assert(view&&view->identity().evaluation_boottime_ns==third.identity.evaluation_boottime_ns);
        assert(view->input().analytical_completion_cut==one.commit_journal_sequence&&view->input().graph_admission_cut==third.input.graph_admission_cut);
        assert(view->windows().at("cgroup:42").size()==1&&view->windows().at("cgroup:42")[0].evidence_id=="event-1");
        const auto& original=view->registers().at(first.process_entity).siblings();assert(original.size()==1&&original[0].dot.sequence==1&&original[0].assertion=="MALICIOUS");
        assert(view->graph().get_current_exec(pending->identity)->immutable_revision_id=="exec-revision:v2:event-3");
        const auto* saved=view.get();const auto copy=*pending;
        auto invalid_limits=completion_limits();invalid_limits.rules=0;
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*pending,scratch,invalid_limits,result_scratch,view,rotated?&prefix:nullptr)==Coordinator::Status::Invalid&&view.get()==saved);
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*pending,scratch,completion_limits(),std::span<uint8_t>(result_scratch).first(1),view,rotated?&prefix:nullptr)==Coordinator::Status::ResourceLimit&&view.get()==saved);
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,copy,scratch,completion_limits(),result_scratch,view,rotated?&prefix:nullptr)==Coordinator::Status::Invalid&&view.get()==saved);
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*pending,std::span<uint8_t>(scratch).first(1),completion_limits(),result_scratch,view,rotated?&prefix:nullptr)==Coordinator::Status::ResourceLimit&&view.get()==saved);
        if(rotated){
            assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*pending,scratch,completion_limits(),result_scratch,view)==Coordinator::Status::Unknown&&view.get()==saved);
        }
        ReceivingCheckpoint absent({f.dir.file("absent-original-root"),boot_bytes(),config().byte_limit});
        assert(coordinator.restore_assessment_input(absent,f.journal,*pending,scratch,completion_limits(),result_scratch,view,rotated?&prefix:nullptr)!=Coordinator::Status::Ok&&view.get()==saved);
        const auto read_bytes=[](const std::string& path){std::ifstream stream(path,std::ios::binary);assert(stream);
            return std::vector<uint8_t>(std::istreambuf_iterator<char>(stream),std::istreambuf_iterator<char>());
        };
        auto damaged=read_bytes(f.dir.file("journal"));assert(!damaged.empty());damaged[0]^=1;
        const auto damaged_path=f.dir.file("damaged-original-journal");
        {std::ofstream stream(damaged_path,std::ios::binary);assert(stream);stream.write(reinterpret_cast<const char*>(damaged.data()),static_cast<std::streamsize>(damaged.size()));assert(stream);}
        std::filesystem::permissions(damaged_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
        ReceivingJournal damaged_journal({damaged_path,boot_bytes(),256,ReceivingJournal::Format::kRecovery});
        assert(coordinator.restore_assessment_input(f.checkpoint,damaged_journal,*pending,scratch,completion_limits(),result_scratch,view,rotated?&prefix:nullptr)!=Coordinator::Status::Ok&&view.get()==saved);
        assert(read_bytes(damaged_path)==damaged); // A query never repairs/resets damaged evidence.
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*pending,scratch,completion_limits(),result_scratch,view,rotated?&prefix:nullptr)==Coordinator::Status::Ok);
        assert(analytical_bytes(restored.windows,restored.registers,6'000'000)==current_bytes&&f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
        for(const auto& v:{first,*second,third}){EvidenceArchive::RecordView record{};assert(f.archive.inspect(v.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==2);}
    }
}
void full_pending_window_preserves_each_original_input(){
    auto owner_bounds=owners_config();owner_bounds.owner_capacity=RuntimeReceivingParticipant::kWorkSlots;
    owner_bounds.revision_claim_capacity=RuntimeReceivingParticipant::kWorkSlots;owner_bounds.detached_claim_capacity=RuntimeReceivingParticipant::kWorkSlots;
    auto retained_bounds=retained_config();retained_bounds.revision_capacity=RuntimeReceivingParticipant::kWorkSlots;
    CompletionFixture f(256,owner_bounds,retained_bounds);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),result_scratch);std::vector<AssessmentRecord::Value> inputs;
    for(size_t n=1;n<=RuntimeReceivingParticipant::kWorkSlots;++n)inputs.push_back(f.admit(n,0));
    uint64_t encoded{};assert(AssessmentRecord::encoded_size(inputs.front(),completion_limits(),encoded)==AssessmentRecord::Status::Ok);
    const auto needed=RuntimeReceivingParticipant::kWorkSlots*4+1+(encoded+ReceivingJournal::kKeyFragmentBytes-1)/ReceivingJournal::kKeyFragmentBytes+1;
    assert(needed<=256);AssessmentCompletionLog::Receipt receipt{};assert(log.store(inputs.front(),5'004'000,receipt)==AssessmentCompletionLog::Status::Ok);
    State restored(f.archive,owner_bounds,retained_bounds);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'005'000,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    std::array<const ObservationAssessmentWork*,RuntimeReceivingParticipant::kWorkSlots> work{};
    const auto collect=[](void* raw,const ObservationAssessmentWork& item)noexcept{
        auto& rows=*static_cast<decltype(work)*>(raw);assert(item.producer_sequence&&item.producer_sequence<=rows.size());
        assert(!rows[item.producer_sequence-1]);rows[item.producer_sequence-1]=&item;return true;
    };
    assert(restored.work.visit_work(collect,&work)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk);
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    const auto current=analytical_bytes(restored.windows,restored.registers,6'000'000);std::unique_ptr<Coordinator::AssessmentInput> view;
    for(size_t n=1;n<work.size();++n){
        assert(work[n]&&coordinator.restore_assessment_input(f.checkpoint,f.journal,*work[n],scratch,completion_limits(),result_scratch,view)==Coordinator::Status::Ok);
        assert(view->identity().sequence==n+1&&view->identity().evaluation_boottime_ns==inputs[n].identity.evaluation_boottime_ns);
        assert(view->input().analytical_completion_cut==0&&view->input().graph_admission_cut==inputs[n].input.graph_admission_cut);
        assert(view->windows().empty()&&view->registers().empty());
        assert(view->graph().get_current_exec(work[n]->identity)->immutable_revision_id=="exec-revision:v2:event-"+std::to_string(n+1));
    }
    const auto* keep=view.get();assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*work[0],scratch,completion_limits(),result_scratch,view)==Coordinator::Status::Invalid&&view.get()==keep);
    assert(coordinator.next_unfinished_assessment()==work[1]&&restored.work.outstanding_assessments()==RuntimeReceivingParticipant::kWorkSlots);
    assert(analytical_bytes(restored.windows,restored.registers,6'000'000)==current&&f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
    for(const auto& v:inputs){EvidenceArchive::RecordView record{};assert(f.archive.inspect(v.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==2);}
}
void mixed_unfinished_inputs_keep_exact_modality_boundaries(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);const auto first=f.admit(1,0);
    const std::array<TestModality,4> modalities{TestModality::kConnect,TestModality::kFile,TestModality::kFork,TestModality::kExit};
    std::array<uint64_t,5> cuts{};cuts[0]=first.input.graph_admission_cut;
    for(size_t i=0;i<modalities.size();++i){
        const auto frame=make_signed_observation(modalities[i],i+2,f.keys);ReceivingStore::Receipt receipt{};
        assert(f.receiving->receive_observation(frame,5'000'200+i*100,receipt)==ReceivingStore::Outcome::kAccepted);cuts[i+1]=f.journal.next_sequence()-1;
    }
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'001'000,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    std::array<const ObservationAssessmentWork*,5> work{};
    const auto collect=[](void* raw,const ObservationAssessmentWork& item)noexcept{
        auto& rows=*static_cast<decltype(work)*>(raw);assert(item.producer_sequence&&item.producer_sequence<=rows.size());rows[item.producer_sequence-1]=&item;return true;
    };
    assert(restored.work.visit_work(collect,&work)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk);
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    const auto process=first.process_entity;const auto nodes=restored.graph.node_count(),edges=restored.graph.get_edges().size();
    const std::string child="proc:v1:"+std::string(kBoot)+":43:1050000:4343:4026531840";
    assert(restored.graph.get_node(process)->exit_time_ns!=0&&restored.graph.has_node(child));
    std::unique_ptr<Coordinator::AssessmentInput> view;
    for(size_t i=0;i<work.size();++i){
        assert(work[i]&&coordinator.restore_assessment_input(f.checkpoint,f.journal,*work[i],scratch,completion_limits(),result_scratch,view)==Coordinator::Status::Ok);
        assert(view->input().graph_admission_cut==cuts[i]&&view->input().analytical_completion_cut==0&&view->windows().empty()&&view->registers().empty());
        assert(view->graph().has_node("endpoint:net:192.0.2.1:443")==(i>=1));
        assert(view->graph().has_node("file:v1:7:1234")==(i>=2));
        assert(view->graph().has_node(child)==(i>=3));
        assert((view->graph().get_node(process)->exit_time_ns!=0)==(i>=4));
    }
    assert(restored.graph.node_count()==nodes&&restored.graph.get_edges().size()==edges&&restored.graph.get_node(process)->exit_time_ns!=0);
    assert(restored.windows.empty()&&restored.registers.empty()&&restored.work.outstanding_assessments()==5&&coordinator.restored_assessment_count()==0);
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
    assert(coordinator.next_unfinished_assessment()==work[0]);
}
void coordinated_completion_routes_once_and_uses_original_graph(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);
    const auto threat=make_signed_observation(TestModality::kExec,1,f.keys,1'000'000,1'050'000,4343,7,9,{},0,"/tmp/first-threat");
    ReceivingStore::Receipt admitted{};assert(f.receiving->receive_observation(threat,5'000'100,admitted)==ReceivingStore::Outcome::kAccepted);
    const auto benign=f.admit(2,0);const auto end=f.journal.next_sequence();
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'300,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto publication_cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&publication_cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*publication_cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;
    const auto* first=coordinator.next_unfinished_assessment();assert(first&&first->producer_sequence==1);
    const ObservationAssessmentWork* second=nullptr;const auto find=[](void* raw,const ObservationAssessmentWork& work)noexcept{
        if(work.producer_sequence==2){*static_cast<const ObservationAssessmentWork**>(raw)=&work;}return true;
    };
    assert(restored.work.visit_work(find,&second)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk&&second);
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    AssessmentRecord::Value result;result.process_entity="unchanged-refusal-output";
    assert(coordinator.assess_and_complete(f.journal,log,publication,*second,nullptr,b0,cf,independence,5'000'400,result)==Coordinator::Status::Invalid);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*first,nullptr,b0,cf,independence,5'000'400,result)==Coordinator::Status::BindingMismatch);
    assert(result.process_entity=="unchanged-refusal-output"&&f.journal.next_sequence()==end&&coordinator.state()==RecoveryState::Ready);
    std::unique_ptr<Coordinator::AssessmentInput> original;
    assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*first,scratch,completion_limits(),result_scratch,original)==Coordinator::Status::Ok);
    assert(original->graph().get_node(benign.process_entity)->binary_path=="/tmp/first-threat"&&restored.graph.get_node(benign.process_entity)->binary_path=="/usr/bin/fixture");
    assert(coordinator.assess_and_complete(f.journal,log,publication,*first,original.get(),b0,cf,independence,5'000'400,result)==Coordinator::Status::Ok);
    assert(result.identity.sequence==1&&result.identity.evaluation_boottime_ns==5'000'100&&result.kind==AssessmentRecord::Kind::RuleResults);
    assert(std::any_of(result.results.begin(),result.results.end(),[](const auto& p){return p.rule_id=="RULE-B0-02-TEMP-DIR-EXEC"&&p.proposal_time_ns==5'000'100;}));
    assert(coordinator.restored_assessment_count()==1&&coordinator.next_unfinished_assessment()==second&&log.stored_count()==1);
    assert(restored.registers.at(benign.process_entity).siblings().size()==1&&restored.registers.at(benign.process_entity).siblings()[0].dot.sequence==1);
    const auto after_first=f.journal.next_sequence();const auto first_id=AssessmentRecord::assessment_id(result.identity);
    // The old snapshot/digest-backed resume witness must not attest modified maps.
    assert(!coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal));
    result.process_entity="duplicate-output-unchanged";
    assert(coordinator.assess_and_complete(f.journal,log,publication,*first,original.get(),b0,cf,independence,5'000'450,result)==Coordinator::Status::AlreadyCompleted);
    assert(result.process_entity=="duplicate-output-unchanged"&&f.journal.next_sequence()==after_first&&log.stored_count()==1);
    // Second admission also had cut0: newer publication cannot be its input.
    assert(coordinator.assess_and_complete(f.journal,log,publication,*second,original.get(),b0,cf,independence,5'000'500,result)==Coordinator::Status::Invalid);
    assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*second,scratch,completion_limits(),result_scratch,original)==Coordinator::Status::Ok);
    assert(original->windows().empty()&&original->input().analytical_completion_cut==0);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*second,original.get(),b0,cf,independence,5'000'500,result)==Coordinator::Status::Ok);
    assert(result.identity.sequence==2&&AssessmentRecord::assessment_id(result.identity)!=first_id);
    assert(std::none_of(result.results.begin(),result.results.end(),[](const auto& p){return p.rule_id=="RULE-B0-02-TEMP-DIR-EXEC";}));
    assert(coordinator.restored_assessment_count()==2&&!coordinator.next_unfinished_assessment()&&restored.work.outstanding_assessments()==2&&restored.owners.live_owners()==2);
    assert(publication.last_published_sequence()==log.last_completion_sequence()&&publication.context_digest()==log.context_digest());
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
    for(const auto* work:{first,second}){EvidenceArchive::RecordView record{};
        EvidenceArchive::ArchiveRef ref{work->evidence.append_log_offset,work->evidence.archive_generation,work->evidence.length,work->evidence.digest};
        assert(f.archive.inspect(ref,record)==EvidenceArchive::Status::kOk&&record.pins==2);
    }
    State restarted(f.archive);Coordinator recovered(config(),restarted.parts(),f.archive,f.replay);
    assert(recovered.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'600,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    assert(recovered.restored_assessment_count()==2&&!recovered.next_unfinished_assessment());
    assert(analytical_bytes(restarted.windows,restarted.registers,6'000'000)==analytical_bytes(restored.windows,restored.registers,6'000'000));
}
void completion_rejects_foreign_log_and_supports_current_input(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536),foreign_scratch(65536);
    (void)f.admit(1,0);State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    const auto foreign_path=f.dir.file("foreign-journal");std::filesystem::copy_file(f.dir.file("journal"),foreign_path);
    ReceivingJournal foreign_journal({foreign_path,boot_bytes(),256,ReceivingJournal::Format::kRecovery});
    AssessmentCompletionLog foreign_log(foreign_journal,*selected,completion_limits(),foreign_scratch);
    assert(foreign_log.status()==AssessmentCompletionLog::Status::Ok);const auto end=f.journal.next_sequence();
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;result.process_entity="unchanged";
    const auto* work=coordinator.next_unfinished_assessment();assert(work);
    assert(coordinator.assess_and_complete(f.journal,foreign_log,publication,*work,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::Invalid);
    assert(result.process_entity=="unchanged"&&f.journal.next_sequence()==end&&foreign_journal.next_sequence()==end&&coordinator.state()==RecoveryState::Ready);
    const auto copy=*work;
    assert(coordinator.assess_and_complete(f.journal,log,publication,copy,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::Invalid);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::Ok);
    assert(result.identity.sequence==1&&coordinator.restored_assessment_count()==1&&!coordinator.next_unfinished_assessment());
    assert(restored.work.outstanding_assessments()==1&&restored.owners.live_owners()==1&&restored.windows.at("cgroup:42").size()==1);
}
void completion_write_failure_is_fail_stop_and_preserves_ownership(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);const auto value=f.admit(1,0);
    const auto end=f.journal.next_sequence();
    const auto backup=f.dir.file("explicit-verified-source");std::filesystem::copy_file(f.dir.file("journal"),backup);
    const auto file_hash=[](const std::string& path){std::ifstream stream(path,std::ios::binary);assert(stream);
        const std::vector<uint8_t> bytes{std::istreambuf_iterator<char>(stream),std::istreambuf_iterator<char>()};return hash_bytes(bytes);
    };
    const auto backup_hash=file_hash(backup);const auto child=::fork();assert(child>=0);
    if(child==0){
        State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
        assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
        auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
        AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
        AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
        BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value output;output.process_entity="unchanged-on-write-failure";
        const auto* work=coordinator.next_unfinished_assessment();assert(work);
        LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        const auto analytics=analytical_bytes(restored.windows,restored.registers,6'000'000);
        struct rlimit limit{};assert(::getrlimit(RLIMIT_FSIZE,&limit)==0);limit.rlim_cur=512;
        assert(::signal(SIGXFSZ,SIG_IGN)!=SIG_ERR&&::setrlimit(RLIMIT_FSIZE,&limit)==0);
        assert(coordinator.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,5'000'300,output)==Coordinator::Status::Unknown);
        assert(coordinator.state()==RecoveryState::Unknown&&!coordinator.next_unfinished_assessment()&&coordinator.restored_assessment_count()==0);
        assert(output.process_entity=="unchanged-on-write-failure"&&log.stored_count()==0&&publication.last_published_sequence()==0);
        assert(restored.work.outstanding_assessments()==1&&restored.owners.live_owners()==1&&f.replay.history_uncertain());
        assert(analytical_bytes(restored.windows,restored.registers,6'000'000)==analytics&&f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok);
        assert(before.watermarks==after.watermarks&&before.used_domains==after.used_domains&&before.validated_time_floor==after.validated_time_floor);
        EvidenceArchive::RecordView record{};assert(f.archive.inspect(value.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==2);
        assert(coordinator.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,5'000'400,output)==Coordinator::Status::Unknown);
        ::_exit(0);
    }
    int status{};assert(::waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    const auto failed_hash=file_hash(f.dir.file("journal"));
    // The fixture's original writer remains locked in the parent. Inspect an
    // exact byte copy rather than treating a lock refusal as recovery evidence.
    const auto failed_copy=f.dir.file("failed-read-copy");std::filesystem::copy_file(f.dir.file("journal"),failed_copy);
    assert(file_hash(failed_copy)==failed_hash);
    ReceivingJournal failed_journal({failed_copy,boot_bytes(),256,ReceivingJournal::Format::kRecovery});
    assert(failed_journal.status()==ReceivingJournal::Status::kOk&&failed_journal.recovery_status()==ReceivingJournal::Status::kUnknown);
    State closed(f.archive);Coordinator refused(config(),closed.parts(),f.archive,f.replay);
    assert(refused.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),failed_journal,5'000'500,scratch,completion_limits(),result_scratch)==Coordinator::Status::Unknown);
    assert(refused.state()==RecoveryState::Unknown&&closed.work.outstanding_assessments()==0&&!refused.next_unfinished_assessment());
    assert(file_hash(f.dir.file("journal"))==failed_hash&&file_hash(backup)==backup_hash);
    // Explicit test-selected verified source; no automatic old-file fallback,
    // erasure or promotion of the interrupted transaction in the failed file.
    ReceivingJournal reopened_journal({backup,boot_bytes(),256,ReceivingJournal::Format::kRecovery});
    assert(reopened_journal.status()==ReceivingJournal::Status::kOk&&reopened_journal.recovery_status()==ReceivingJournal::Status::kOk&&reopened_journal.next_sequence()==end);
    State restored(f.archive);Coordinator recovery(config(),restored.parts(),f.archive,f.replay);
    assert(recovery.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),reopened_journal,5'000'500,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    const auto* work=recovery.next_unfinished_assessment();assert(work&&work->producer_sequence==1&&recovery.restored_assessment_count()==0);
    auto selected=recovery.selected_cut(f.checkpoint,reopened_journal);auto cut=recovery.assessment_cut(f.checkpoint,f.checkpoint,reopened_journal);assert(selected&&cut);
    AssessmentCompletionLog log(reopened_journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;
    assert(recovery.assess_and_complete(reopened_journal,log,publication,*work,nullptr,b0,cf,independence,5'000'600,result)==Coordinator::Status::Ok);
    assert(recovery.restored_assessment_count()==1&&!recovery.next_unfinished_assessment()&&f.replay.history_uncertain());
    assert(result.context_incomplete&&file_hash(f.dir.file("journal"))==failed_hash);
}
void completion_capacity_failure_never_consumes_or_publishes_work(){
    CompletionFixture f(8);std::vector<uint8_t> scratch(65536),result_scratch(65536);const auto admitted=f.admit(1,0);
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;result.process_entity="unchanged-capacity";
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);const auto end=f.journal.next_sequence();
    const auto* work=coordinator.next_unfinished_assessment();assert(work);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::ResourceLimit);
    assert(coordinator.state()==RecoveryState::Failed&&!coordinator.next_unfinished_assessment()&&coordinator.restored_assessment_count()==0);
    assert(f.journal.next_sequence()==end&&log.stored_count()==0&&publication.last_published_sequence()==0&&restored.windows.empty()&&restored.registers.empty());
    assert(result.process_entity=="unchanged-capacity"&&restored.work.outstanding_assessments()==1&&restored.owners.live_owners()==1);
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before.watermarks==after.watermarks);
    EvidenceArchive::RecordView view{};assert(f.archive.inspect(admitted.identity.archive,view)==EvidenceArchive::Status::kOk&&view.pins==2);
}
void completed_receiver_transaction_survives_exit_and_sigkill(){
    for(bool killed:{false,true}){
        TempDir dir;const auto archive_config=EvidenceArchive::Config{dir.file("archive"),1U<<20,128,65536};
        const auto checkpoint_config=ReceivingCheckpoint::Config{dir.file("checkpoint"),boot_bytes(),config().byte_limit};
        const auto journal_config=ReceivingJournal::Config{dir.file("journal"),boot_bytes(),256,ReceivingJournal::Format::kRecovery};
        ReceivingCheckpoint::Descriptor selected_checkpoint{};
        {
            LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
            EvidenceArchive archive(archive_config);State state(archive);ReceivingCheckpoint checkpoint(checkpoint_config);ReceivingJournal journal(journal_config);
            auto selected=select_cut(state,replay,archive,checkpoint,journal,5'000'000);assert(selected);selected_checkpoint=selected->checkpoint();
            ProtoDecoder::TrustedEvidenceKeys keys;DurableReceivingParticipant durable(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
            ReceivingStore receiver(replay,archive,state.retained,keys,durable);ReceivingStore::Receipt receipt{};
            assert(receiver.receive_exec(make_signed_exec(1,keys),5'000'100,receipt)==ReceivingStore::Outcome::kAccepted);
        } // Every writer/lock closes before the new child opens these exact files.
        int pipefd[2]{};assert(::pipe(pipefd)==0);const auto child=::fork();assert(child>=0);
        if(child==0){
            ::close(pipefd[0]);LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'200,error));
            EvidenceArchive archive(archive_config);ReceivingCheckpoint checkpoint(checkpoint_config);ReceivingJournal journal(journal_config);State state(archive);
            Coordinator coordinator(config(),state.parts(),archive,replay);std::vector<uint8_t> scratch(65536),result_scratch(65536);
            assert(coordinator.restore_with_assessment_tail(checkpoint,selected_checkpoint,journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
            auto selected=coordinator.selected_cut(checkpoint,journal);auto cut=coordinator.assessment_cut(checkpoint,checkpoint,journal);assert(selected&&cut);
            AssessmentCompletionLog log(journal,*selected,completion_limits(),result_scratch);
            AssessmentPublication publication(config().context,*selected,*cut,config().analytical,state.windows,state.registers);
            BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;
            const auto* work=coordinator.next_unfinished_assessment();assert(work);
            assert(coordinator.assess_and_complete(journal,log,publication,*work,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::Ok);
            assert(!coordinator.next_unfinished_assessment()&&coordinator.restored_assessment_count()==1);
            const auto id=AssessmentRecord::assessment_id(result.identity);assert(::write(pipefd[1],id.data(),id.size())==static_cast<ssize_t>(id.size()));
            if(killed){for(;;)::pause();}::_exit(0);
        }
        ::close(pipefd[1]);AssessmentRecord::Digest expected{};
        assert(::read(pipefd[0],expected.data(),expected.size())==static_cast<ssize_t>(expected.size()));::close(pipefd[0]);
        if(killed)assert(::kill(child,SIGKILL)==0);
        int status{};assert(::waitpid(child,&status,0)==child);
        assert(killed?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):(WIFEXITED(status)&&WEXITSTATUS(status)==0));
        LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'500,error));
        EvidenceArchive archive(archive_config);ReceivingCheckpoint checkpoint(checkpoint_config);ReceivingJournal journal(journal_config);State restored(archive);
        std::vector<uint8_t> scratch(65536),result_scratch(65536);Coordinator coordinator(config(),restored.parts(),archive,replay);
        assert(coordinator.restore_with_assessment_tail(checkpoint,selected_checkpoint,journal,5'000'500,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
        assert(coordinator.restored_assessment_count()==1&&!coordinator.next_unfinished_assessment()&&restored.owners.live_owners()==1);
        auto selected=coordinator.selected_cut(checkpoint,journal);auto cut=coordinator.assessment_cut(checkpoint,checkpoint,journal);assert(selected&&cut);
        AssessmentCompletionLog log(journal,*selected,completion_limits(),result_scratch);size_t found{};
        const auto inspect=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt&){
            auto& pair=*static_cast<std::pair<const AssessmentRecord::Digest*,size_t*>*>(raw);assert(AssessmentRecord::assessment_id(value.identity)==*pair.first);++*pair.second;return true;
        };std::pair<const AssessmentRecord::Digest*,size_t*> oracle{&expected,&found};
        assert(log.visit_stored(inspect,&oracle)==AssessmentCompletionLog::Status::Ok&&found==1);
        AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
        BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value output;const auto end=journal.next_sequence();
        assert(coordinator.assess_and_complete(journal,log,publication,*restored.work.next_assessment(),nullptr,b0,cf,independence,5'000'600,output)==Coordinator::Status::AlreadyCompleted&&journal.next_sequence()==end);
        ReceivingCheckpoint prefix({dir.file("completion-prefix"),boot_bytes(),1U<<20});RecoveryBinding binding{};binding.context=config().context;
        binding.checkpoint_generation=2;binding.journal_cut=journal.next_sequence()-1;assert(replay.inspect(binding.replay)==LocalV2Replay::InspectionStatus::Ok);
        ReceivingCheckpoint::Descriptor next_root{};
        assert(coordinator.save_with_assessments(checkpoint,binding,5'000'700,selected_checkpoint,log,publication,prefix,{},next_root)==Coordinator::Status::Ok);
        struct Guard {Coordinator* coordinator;ReceivingCheckpoint* core;ReceivingCheckpoint* prefix;ReceivingCheckpoint::Descriptor selected;} guard{&coordinator,&checkpoint,&prefix,next_root};
        const auto select=[](void* raw,uint64_t boundary,const ReceivingJournal::Digest& digest)noexcept{
            auto& g=*static_cast<Guard*>(raw);return boundary==g.selected.journal_cut&&digest==g.selected.digest&&g.coordinator->validates_assessment_checkpoint(*g.core,*g.prefix,g.selected);
        };
        assert(journal.compact(next_root.journal_cut,next_root.digest,select,&guard)==ReceivingJournal::Status::kOk);
        selected=coordinator.selected_cut(checkpoint,journal);cut=coordinator.assessment_cut(checkpoint,prefix,journal);assert(selected&&cut);
        AssessmentCompletionLog resumed_log(journal,*selected,completion_limits(),result_scratch,prefix,cut->prefix(),5'000'700);
        AssessmentPublication resumed_publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
        ProtoDecoder::TrustedEvidenceKeys keys;DurableReceivingParticipant durable(durable_config(),restored.work,restored.owners,restored.historical,journal,replay,keys,selected);
        assert(durable.status()==AdmissionParticipant::Status::kOk);
        ReceivingStore receiver(replay,archive,restored.retained,keys,durable);
        const auto frame=make_signed_observation(TestModality::kExec,2,keys,1'000'000,1'050'000,4343,7,9,{},4'000'000,"/usr/bin/fresh-control");ReceivingStore::Receipt receipt{};
        assert(receiver.receive_observation(frame,5'900'000,receipt)==ReceivingStore::Outcome::kAccepted);
        const auto* control=coordinator.next_unfinished_assessment();assert(control&&control->producer_sequence==2);
        assert(coordinator.assess_and_complete(journal,resumed_log,resumed_publication,*control,nullptr,b0,cf,independence,5'900'100,output)==Coordinator::Status::Ok);
        assert(output.identity.sequence==2&&coordinator.restored_assessment_count()==2&&!coordinator.next_unfinished_assessment());
    }
}
void completion_drains_full_window_without_rewriting_original_input(){
    auto owners=owners_config();owners.owner_capacity=RuntimeReceivingParticipant::kWorkSlots;
    owners.revision_claim_capacity=RuntimeReceivingParticipant::kWorkSlots;owners.detached_claim_capacity=RuntimeReceivingParticipant::kWorkSlots;
    auto retained=retained_config();retained.revision_capacity=RuntimeReceivingParticipant::kWorkSlots;
    const auto limits=completion_limits();const auto rows=1+RuntimeReceivingParticipant::kWorkSlots*(4+(limits.encoded_bytes+ReceivingJournal::kKeyFragmentBytes-1)/ReceivingJournal::kKeyFragmentBytes+1);
    CompletionFixture f(static_cast<uint32_t>(rows),owners,retained);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    for(size_t n=1;n<=RuntimeReceivingParticipant::kWorkSlots;++n)(void)f.admit(n,0);
    State restored(f.archive,owners,retained);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'004'000,scratch,limits,result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,limits,result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    std::unique_ptr<Coordinator::AssessmentInput> original;
    for(size_t n=1;n<=RuntimeReceivingParticipant::kWorkSlots;++n){
        const auto* work=coordinator.next_unfinished_assessment();assert(work&&work->producer_sequence==n);
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*work,scratch,limits,result_scratch,original)==Coordinator::Status::Ok);
        assert(original->input().analytical_completion_cut==0&&original->windows().empty());
        assert(coordinator.assess_and_complete(f.journal,log,publication,*work,original.get(),b0,cf,independence,5'005'000+n,result)==Coordinator::Status::Ok);
        assert(result.identity.sequence==n&&result.identity.evaluation_boottime_ns==5'000'000+n*100&&result.input.analytical_completion_cut==0);
        assert(coordinator.restored_assessment_count()==n&&log.stored_count()==n);
        EvidenceArchive::RecordView evidence{};assert(f.archive.inspect(result.identity.archive,evidence)==EvidenceArchive::Status::kOk&&evidence.pins==2);
    }
    assert(!coordinator.next_unfinished_assessment()&&restored.work.outstanding_assessments()==RuntimeReceivingParticipant::kWorkSlots&&restored.owners.live_owners()==RuntimeReceivingParticipant::kWorkSlots);
    assert(restored.windows.at("cgroup:42").size()==RuntimeReceivingParticipant::kWorkSlots&&publication.context_digest()==log.context_digest());
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
}
void completion_preserves_lifecycle_and_all_modality_results(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);ReceivingStore::Receipt admitted{};
    const std::array<TestModality,5> modalities{TestModality::kExec,TestModality::kConnect,TestModality::kFile,TestModality::kFork,TestModality::kExit};
    for(size_t i=0;i<modalities.size();++i){const auto frame=make_signed_observation(modalities[i],i+1,f.keys,1'000'000,1'050'000,4343,7,9,{},0,"/tmp/sh");
        assert(f.receiving->receive_observation(frame,5'000'100+i*100,admitted)==ReceivingStore::Outcome::kAccepted);
    }
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'001'000,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;
    std::unique_ptr<Coordinator::AssessmentInput> original;
    for(size_t i=0;i<modalities.size();++i){const auto* work=coordinator.next_unfinished_assessment();assert(work&&work->producer_sequence==i+1);
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*work,scratch,completion_limits(),result_scratch,original)==Coordinator::Status::Ok);
        assert(coordinator.assess_and_complete(f.journal,log,publication,*work,original.get(),b0,cf,independence,5'002'000+i,result)==Coordinator::Status::Ok);
        if(i==0)assert(std::any_of(result.results.begin(),result.results.end(),[](const auto& p){return p.rule_id=="RULE-B0-02-TEMP-DIR-EXEC";}));
        if(i==1)assert(std::any_of(result.results.begin(),result.results.end(),[](const auto& p){return p.rule_id=="RULE-B0-05-REVERSE-SHELL-SOCKET";}));
        if(i>=3)assert(result.kind==AssessmentRecord::Kind::LifecycleState&&result.results.empty());
        for(const auto& rule:result.results)assert(rule.proposal_time_ns==work->prepared_boottime_ns);
    }
    assert(coordinator.restored_assessment_count()==5&&!coordinator.next_unfinished_assessment()&&restored.windows.at("cgroup:42").size()==3);
    assert(restored.owners.live_owners()==5&&restored.work.outstanding_assessments()==5);
}
void queued_completion_refuses_reordering(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536);
    AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
    const auto first=f.admit(1,0),second=f.admit(2,0);const auto before=f.journal.next_sequence();
    AssessmentCompletionLog::Receipt out{};
    assert(log.store(second,5'000'350,out)==AssessmentCompletionLog::Status::Invalid);
    assert(f.journal.next_sequence()==before&&log.stored_count()==0);
    assert(log.store(first,5'000'450,out)==AssessmentCompletionLog::Status::Ok);
    assert(log.store(second,5'000'550,out)==AssessmentCompletionLog::Status::Ok);
}
void stored_result_transaction_recovers_without_finishing_work(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536);
    AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
    assert(log.status()==AssessmentCompletionLog::Status::Ok&&log.stored_count()==0);
    const auto first=f.admit(1,log.last_completion_sequence());const auto prior=log.context_digest();
    const auto before=f.journal.next_sequence();AssessmentCompletionLog::Receipt receipt{};
    assert(log.store(first,5'000'150,receipt)==AssessmentCompletionLog::Status::Ok);
    assert(receipt.first_journal_sequence==before&&receipt.commit_journal_sequence==f.journal.next_sequence()-1);
    assert(receipt.assessment_id==AssessmentRecord::assessment_id(first.identity)&&log.stored_count()==1&&log.context_digest()!=prior);
    const auto first_receipt=receipt;const auto after=f.journal.next_sequence();
    assert(log.store(first,5'000'151,receipt)==AssessmentCompletionLog::Status::AlreadyStored&&receipt==first_receipt);
    assert(f.journal.next_sequence()==after&&log.stored_count()==1);
    auto conflicting=first;conflicting.context_incomplete=true;
    assert(log.store(conflicting,5'000'152,receipt)==AssessmentCompletionLog::Status::Conflict&&f.journal.next_sequence()==after);
    assert(f.state.work.outstanding_assessments()==1&&f.state.owners.live_owners()==1);
    EvidenceArchive::RecordView evidence{};assert(f.archive.inspect(first.identity.archive,evidence)==EvidenceArchive::Status::kOk&&evidence.pins==2);
    AssessmentCompletionLog reopened(f.journal,*f.selected,completion_limits(),scratch);
    assert(reopened.status()==AssessmentCompletionLog::Status::Ok&&reopened.stored_count()==1&&reopened.context_digest()==log.context_digest());
    size_t visits{};const auto visit=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt& stored){
        auto& seen=*static_cast<size_t*>(raw);assert(value.identity.sequence==++seen&&stored.sequence==seen&&stored.completed_boottime_ns==5'000'150);return true;
    };
    assert(reopened.visit_stored(visit,&visits)==AssessmentCompletionLog::Status::Ok&&visits==1);
    auto second=f.admit(2,reopened.last_completion_sequence());
    const auto unchanged=f.journal.next_sequence();const auto keep=receipt;
    auto wrong=second;--wrong.input.analytical_completion_cut;
    assert(reopened.store(wrong,5'000'250,receipt)==AssessmentCompletionLog::Status::Invalid&&receipt==keep);
    wrong=second;++wrong.identity.archive.generation;
    assert(reopened.store(wrong,5'000'250,receipt)==AssessmentCompletionLog::Status::Invalid&&f.journal.next_sequence()==unchanged);
    wrong=second;wrong.identity.context.model[0]^=1;
    assert(reopened.store(wrong,5'000'250,receipt)==AssessmentCompletionLog::Status::Invalid&&f.journal.next_sequence()==unchanged);
    assert(reopened.store(second,4'000'000,receipt)==AssessmentCompletionLog::Status::Invalid&&f.journal.next_sequence()==unchanged);
    // Several full rule outputs may have the same display ID but retain their
    // distinct immutable rule/result IDs in one committed assessment record.
    second.kind=AssessmentRecord::Kind::RuleResults;
    for(unsigned i=0;i<2;++i){ActionProposalObject p;p.proposal_id="same-display-id";p.rule_id="rule-"+std::to_string(i);
        p.target_entity_id=second.process_entity;p.proposal_time_ns=second.identity.evaluation_boottime_ns;
        p.supporting_evidence_ids={"event-2"};p.estimated_security_benefit=.5+i*.1;second.results.push_back(std::move(p));}
    assert(reopened.store(second,5'000'250,receipt)==AssessmentCompletionLog::Status::Ok&&reopened.stored_count()==2);
    AssessmentCompletionLog reload(f.journal,*f.selected,completion_limits(),scratch);assert(reload.status()==AssessmentCompletionLog::Status::Ok);
    size_t results{};const auto rules=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt&){
        if(value.identity.sequence==2){assert(value.results.size()==2&&value.results[0].proposal_id==value.results[1].proposal_id);
            assert(value.results[0].rule_id!=value.results[1].rule_id);*static_cast<size_t*>(raw)=value.results.size();}return true;
    };
    assert(reload.visit_stored(rules,&results)==AssessmentCompletionLog::Status::Ok&&results==2);
    const auto declined=[](void*,const AssessmentRecord::Value&,const AssessmentCompletionLog::Receipt&){return false;};
    assert(reload.visit_stored(declined,nullptr)==AssessmentCompletionLog::Status::Unknown&&reload.status()==AssessmentCompletionLog::Status::Ok);
    assert(f.state.work.outstanding_assessments()==2); // storage cannot release or finish owned work
}
void result_storage_refusal_and_partial_tail_stay_closed(){
    {
        CompletionFixture f(8);std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
        const auto value=f.admit(1,0);const auto before=f.journal.next_sequence();AssessmentCompletionLog::Receipt out{};
        assert(log.store(value,5'000'150,out)==AssessmentCompletionLog::Status::ResourceLimit);
        assert(f.journal.next_sequence()==before&&log.stored_count()==0&&f.state.work.outstanding_assessments()==1);
    }
    {
        CompletionFixture f;std::vector<uint8_t> scratch(65536);const auto value=f.admit(1,0);
        ReceivingJournal::Entry fragment{};assert(f.journal.read(value.input.graph_admission_cut,fragment)==ReceivingJournal::Status::kOk);
        fragment.kind=ReceivingJournal::Kind::kAssessmentResultFragment;fragment.transaction=f.journal.next_sequence();
        fragment.result_fragment.encoded_bytes=120;fragment.result_fragment.length=120;fragment.result_fragment.bytes.fill(1);
        ReceivingJournal::Reservation reserved{};uint64_t sequence{};assert(f.journal.reserve(1,reserved)==ReceivingJournal::Status::kOk);
        assert(f.journal.append(reserved,fragment,sequence)==ReceivingJournal::Status::kOk);
        const auto before=f.journal.next_sequence();AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
        assert(log.status()==AssessmentCompletionLog::Status::Unknown&&log.stored_count()==0);
        AssessmentCompletionLog::Receipt out{};assert(log.store(value,5'000'150,out)==AssessmentCompletionLog::Status::Unknown);
        assert(f.journal.next_sequence()==before&&f.state.work.outstanding_assessments()==1);
    }
}

void result_transactions_survive_process_exit_and_reject_corrupt_chains(){
    for(const bool killed:std::array<bool,2>{false,true}){
        CompletionFixture f;TempDir preserved;const auto value=f.admit(1,0);int pipefd[2]{};assert(::pipe(pipefd)==0);
        const auto child=::fork();assert(child>=0);
        if(child==0){
            ::close(pipefd[0]);std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
            AssessmentCompletionLog::Receipt receipt{};assert(log.store(value,5'000'150,receipt)==AssessmentCompletionLog::Status::Ok);
            std::filesystem::copy_file(f.dir.file("journal"),preserved.file("journal"));
            assert(::write(pipefd[1],&receipt,sizeof(receipt))==static_cast<ssize_t>(sizeof(receipt)));
            if(killed){::raise(SIGKILL);::_exit(99);}::_exit(0);
        }
        ::close(pipefd[1]);AssessmentCompletionLog::Receipt expected{};size_t bytes{};
        while(bytes<sizeof(expected)){const auto n=::read(pipefd[0],reinterpret_cast<uint8_t*>(&expected)+bytes,sizeof(expected)-bytes);assert(n>0);bytes+=static_cast<size_t>(n);}
        ::close(pipefd[0]);int status{};assert(::waitpid(child,&status,0)==child);
        assert(killed?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):(WIFEXITED(status)&&WEXITSTATUS(status)==0));
        ReceivingJournal reopened({preserved.file("journal"),boot_bytes(),256,ReceivingJournal::Format::kRecovery});
        std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(reopened,*f.selected,completion_limits(),scratch);
        assert(log.status()==AssessmentCompletionLog::Status::Ok&&log.stored_count()==1);
        AssessmentCompletionLog::Receipt actual{};const auto end=reopened.next_sequence();
        assert(log.store(value,5'000'151,actual)==AssessmentCompletionLog::Status::AlreadyStored&&actual==expected&&reopened.next_sequence()==end);
        assert(f.state.work.outstanding_assessments()==1&&f.state.owners.live_owners()==1);
        // Re-encode valid journal entries with inconsistent semantic content;
        // row checksums remain valid, so the transaction validator is the oracle.
        for(int fault=0;fault<4;++fault){
            const auto name="corrupt-"+std::to_string(fault);ReceivingJournal corrupt({preserved.file(name.c_str()),boot_bytes(),256,ReceivingJournal::Format::kRecovery});
            auto guard=[](void* raw,uint64_t cut,const ReceivingJournal::Digest& digest)noexcept{
                const auto& selected=*static_cast<const Coordinator::CommittedCut*>(raw);return cut==selected.checkpoint().journal_cut&&digest==selected.checkpoint().digest;
            };
            assert(corrupt.compact(0,f.selected->checkpoint().digest,guard,&*f.selected)==ReceivingJournal::Status::kOk);
            ReceivingJournal::Reservation reserved{};assert(corrupt.reserve(static_cast<uint32_t>(end),reserved)==ReceivingJournal::Status::kOk);
            for(uint64_t seq=1;seq<end;++seq){ReceivingJournal::Entry row{};assert(reopened.read(seq,row)==ReceivingJournal::Status::kOk);
                if(row.kind==ReceivingJournal::Kind::kAssessmentResultCommitted){
                    if(fault==0)row.result_completion.prior_context_digest[0]^=1;
                    if(fault==1)row.result_completion.next_context_digest[0]^=1;
                    if(fault==2)row.result_completion.record_digest[0]^=1;
                }
                if(fault==3&&row.kind==ReceivingJournal::Kind::kAssessmentResultFragment&&row.result_fragment.offset==0)row.result_fragment.bytes[0]^=1;
                uint64_t sequence{};assert(corrupt.append(reserved,row,sequence)==ReceivingJournal::Status::kOk&&sequence==seq);
            }
            assert(corrupt.cancel(reserved)==ReceivingJournal::Status::kOk);
            AssessmentCompletionLog rejected(corrupt,*f.selected,completion_limits(),scratch);
            assert(rejected.status()==AssessmentCompletionLog::Status::Corrupt&&rejected.stored_count()==0);
            size_t calls{};const auto no_visit=[](void* raw,const AssessmentRecord::Value&,const AssessmentCompletionLog::Receipt&){++*static_cast<size_t*>(raw);return true;};
            assert(rejected.visit_stored(no_visit,&calls)==AssessmentCompletionLog::Status::Corrupt&&calls==0);
        }
    }
}
void failed_result_write_does_not_finish_or_consume_replay(){
    CompletionFixture f;const auto value=f.admit(1,0);LocalV2Replay::Snapshot before{},after{};
    assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);const auto child=::fork();assert(child>=0);
    if(child==0){
        std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
        struct rlimit limit{};assert(::getrlimit(RLIMIT_FSIZE,&limit)==0);limit.rlim_cur=512;
        assert(::signal(SIGXFSZ,SIG_IGN)!=SIG_ERR&&::setrlimit(RLIMIT_FSIZE,&limit)==0);
        AssessmentCompletionLog::Receipt receipt{};assert(log.store(value,5'000'150,receipt)==AssessmentCompletionLog::Status::Unknown);
        assert(log.status()==AssessmentCompletionLog::Status::Unknown&&log.stored_count()==0);
        assert(f.state.work.outstanding_assessments()==1&&f.state.owners.live_owners()==1);
        assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&after==before);
        EvidenceArchive::RecordView record{};assert(f.archive.inspect(value.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==2);
        ::_exit(0);
    }
    int status{};assert(::waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&after==before);
}

std::vector<uint8_t> analytical_bytes(const LocalAnalyticalCheckpoint::WindowMap& windows,
    const LocalAnalyticalCheckpoint::RegisterMap& registers,uint64_t now=6'000'000){
    std::vector<uint8_t> out;const auto write=[](void* raw,std::span<const uint8_t> bytes){
        auto& encoded=*static_cast<std::vector<uint8_t>*>(raw);encoded.insert(encoded.end(),bytes.begin(),bytes.end());return true;};
    assert(LocalAnalyticalCheckpoint::write_checkpoint(config().analytical,windows,registers,now,write,&out)==LocalAnalyticalCheckpoint::Status::kOk);return out;
}
void publication_requires_result_commit_and_restores_one_causal_claim(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
    AssessmentPublication publication(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
    assert(publication.status()==AssessmentPublication::Status::Ok);
    auto value=f.admit(1,0);value.kind=AssessmentRecord::Kind::RuleResults;value.context_incomplete=true;
    for(unsigned i=0;i<2;++i){ActionProposalObject p;p.proposal_id="same-display";p.rule_id="rule-"+std::to_string(i);
        p.target_entity_id=value.process_entity;p.proposal_time_ns=value.identity.evaluation_boottime_ns;
        p.estimated_security_benefit=.5+i*.2;p.supporting_evidence_ids={"event-1"};value.results.push_back(std::move(p));}
    const auto work=*f.state.work.next_assessment();const auto before=analytical_bytes(f.state.windows,f.state.registers);
    AssessmentPublication::Reservation prepared{};
    assert(publication.prepare(work,value,prepared)==AssessmentPublication::Status::Ok);
    const auto* staged=publication.prepared_value(prepared);assert(staged&&staged->results.size()==2);
    assert(staged->results[0].require_human_override&&staged->results[1].require_human_override);
    assert(analytical_bytes(f.state.windows,f.state.registers)==before);
    AssessmentCompletionLog::Receipt receipt{};
    assert(publication.commit(prepared,log,receipt)==AssessmentPublication::Status::Invalid);
    assert(analytical_bytes(f.state.windows,f.state.registers)==before&&publication.prepared_value(prepared));
    assert(log.store(*staged,5'000'150,receipt)==AssessmentCompletionLog::Status::Ok);
    assert(publication.commit(prepared,log,receipt)==AssessmentPublication::Status::Ok);
    assert(!publication.prepared_value(prepared)&&publication.commit(prepared,log,receipt)==AssessmentPublication::Status::Stale);
    assert(publication.last_published_sequence()==receipt.commit_journal_sequence&&publication.context_digest()==receipt.next_context_digest);
    const auto& reg=f.state.registers.at(value.process_entity);assert(reg.siblings().size()==1&&reg.siblings()[0].confidence==.7);
    assert(f.state.windows.at("cgroup:42").size()==1&&f.state.windows.at("cgroup:42")[0].evidence_id=="event-1");
    assert(f.state.work.outstanding_assessments()==1&&f.state.owners.live_owners()==1);
    const auto published=analytical_bytes(f.state.windows,f.state.registers);
    auto mismatch=value;mismatch.identity.sequence=2;
    assert(publication.prepare(work,mismatch,prepared)==AssessmentPublication::Status::Invalid&&analytical_bytes(f.state.windows,f.state.registers)==published);
    assert(publication.prepare(work,value,prepared)==AssessmentPublication::Status::Conflict&&analytical_bytes(f.state.windows,f.state.registers)==published);
    // Recover committed analytical transitions privately in stored order, with
    // the exact preserved observation and evaluation time. No rule recompute.
    LocalAnalyticalCheckpoint::WindowMap restored_windows;LocalAnalyticalCheckpoint::RegisterMap restored_registers;
    AssessmentPublication restored(config().context,*f.selected,config().analytical,restored_windows,restored_registers);
    struct Context{AssessmentPublication* publication;AssessmentCompletionLog* log;const ObservationAssessmentWork* work;size_t calls{};} context{&restored,&log,&work};
    const auto restore=[](void* raw,const AssessmentRecord::Value& result,const AssessmentCompletionLog::Receipt& stored_receipt){
        auto& c=*static_cast<Context*>(raw);AssessmentPublication::Reservation reservation{};
        assert(c.publication->prepare(*c.work,result,reservation)==AssessmentPublication::Status::Ok);
        assert(c.publication->commit(reservation,*c.log,stored_receipt)==AssessmentPublication::Status::Ok);++c.calls;return true;
    };
    assert(log.visit_stored(restore,&context)==AssessmentCompletionLog::Status::Ok&&context.calls==1);
    assert(analytical_bytes(restored_windows,restored_registers)==published);
}
void canceled_or_unstored_publication_preserves_analytical_context(){
    CompletionFixture f(8);std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
    AssessmentPublication publication(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
    const auto value=f.admit(1,0);const auto work=*f.state.work.next_assessment();
    const auto empty=analytical_bytes(f.state.windows,f.state.registers);AssessmentPublication::Reservation prepared{};
    assert(publication.prepare(work,value,prepared)==AssessmentPublication::Status::Ok);
    auto wrong=prepared;++wrong.instance;assert(!publication.cancel(wrong)&&!publication.prepared_value(wrong));
    AssessmentCompletionLog::Receipt receipt{};
    assert(log.store(*publication.prepared_value(prepared),5'000'150,receipt)==AssessmentCompletionLog::Status::ResourceLimit);
    assert(analytical_bytes(f.state.windows,f.state.registers)==empty&&publication.cancel(prepared));
    assert(!publication.cancel(prepared)&&f.state.work.outstanding_assessments()==1);
    auto inconsistent=value;++inconsistent.identity.archive.generation;
    assert(publication.prepare(work,inconsistent,prepared)==AssessmentPublication::Status::Invalid);
    inconsistent=value;inconsistent.process_entity="process-newer-reused-pid";
    assert(publication.prepare(work,inconsistent,prepared)==AssessmentPublication::Status::Invalid);
    assert(analytical_bytes(f.state.windows,f.state.registers)==empty);
}

void publication_replay_is_ordered_and_preserves_concurrent_conflicts(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
    AssessmentPublication publication(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
    const auto first=f.admit(1,0);const auto first_work=*f.state.work.next_assessment();AssessmentPublication::Reservation prepared{};
    assert(publication.prepare(first_work,first,prepared)==AssessmentPublication::Status::Ok);
    AssessmentCompletionLog::Receipt first_receipt{};assert(log.store(*publication.prepared_value(prepared),5'000'150,first_receipt)==AssessmentCompletionLog::Status::Ok);
    auto forged=first_receipt;forged.record_digest[0]^=1;
    assert(publication.commit(prepared,log,forged)==AssessmentPublication::Status::Invalid&&f.state.windows.empty());
    assert(publication.commit(prepared,log,first_receipt)==AssessmentPublication::Status::Ok);
    assert(f.state.registers.at(first.process_entity).siblings().empty()); // no-rule is not benign
    // Pre-existing concurrent uncertainty must survive this new local claim.
    f.state.registers.at(first.process_entity).update(first.process_entity,"BENIGN",.9,5'000'150,"other-verified-replica",1);
    auto second=f.admit(2,first_receipt.commit_journal_sequence);second.kind=AssessmentRecord::Kind::RuleResults;
    ActionProposalObject rule;rule.rule_id="one-rule";rule.target_entity_id=second.process_entity;
    rule.proposal_time_ns=second.identity.evaluation_boottime_ns;rule.estimated_security_benefit=.7;rule.supporting_evidence_ids={"event-2"};second.results.push_back(rule);
    const ObservationAssessmentWork* second_pointer=nullptr;
    const auto find=[](void* raw,const ObservationAssessmentWork& work)noexcept{
        if(work.producer_sequence==2){*static_cast<const ObservationAssessmentWork**>(raw)=&work;}
        return true;
    };
    assert(f.state.work.visit_work(find,&second_pointer)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk&&second_pointer);
    const auto second_work=*second_pointer;const auto before=analytical_bytes(f.state.windows,f.state.registers);
    assert(publication.prepare(second_work,second,prepared)==AssessmentPublication::Status::Ok);
    assert(analytical_bytes(f.state.windows,f.state.registers)==before);
    AssessmentCompletionLog::Receipt second_receipt{};
    assert(log.store(*publication.prepared_value(prepared),5'000'250,second_receipt)==AssessmentCompletionLog::Status::Ok);
    assert(publication.commit(prepared,log,second_receipt)==AssessmentPublication::Status::Ok);
    const auto& reg=f.state.registers.at(first.process_entity);assert(reg.siblings().size()==2&&reg.conflict_mass()>0);
    assert(std::any_of(reg.siblings().begin(),reg.siblings().end(),[](const auto& c){return c.assertion=="BENIGN"&&c.dot.replica_id=="other-verified-replica";}));
    // A fresh restoration cannot skip the first committed analytical preimage.
    LocalAnalyticalCheckpoint::WindowMap windows;LocalAnalyticalCheckpoint::RegisterMap registers;
    AssessmentPublication restored(config().context,*f.selected,config().analytical,windows,registers);
    assert(restored.prepare(second_work,second,prepared)==AssessmentPublication::Status::Conflict&&windows.empty()&&registers.empty());
    assert(restored.prepare(first_work,first,prepared)==AssessmentPublication::Status::Ok);
    assert(restored.commit(prepared,log,first_receipt)==AssessmentPublication::Status::Ok);
    const auto already=analytical_bytes(windows,registers);
    assert(restored.prepare(first_work,first,prepared)==AssessmentPublication::Status::Conflict&&analytical_bytes(windows,registers)==already);
    assert(restored.prepare(second_work,second,prepared)==AssessmentPublication::Status::Ok);
    // The second live result included a prior concurrent register mutation that
    // was deliberately omitted from this incomplete restored context. Its
    // immutable record cannot be substituted by a changed staged result.
    const auto* staged=restored.prepared_value(prepared);assert(staged&&!staged->results[0].require_human_override);
    assert(restored.commit(prepared,log,second_receipt)==AssessmentPublication::Status::Invalid);
    assert(analytical_bytes(windows,registers)==already&&restored.cancel(prepared));
    auto wrong_bounds=config().analytical;wrong_bounds.boot_id[0]^=1;
    LocalAnalyticalCheckpoint::WindowMap wrong_windows;LocalAnalyticalCheckpoint::RegisterMap wrong_registers;
    AssessmentPublication wrong(config().context,*f.selected,wrong_bounds,wrong_windows,wrong_registers);
    assert(wrong.status()==AssessmentPublication::Status::Unknown);
}

void stored_publication_keeps_original_context_without_clearing_current_unknown(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
    AssessmentPublication original(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
    auto value=f.admit(1,0);value.kind=AssessmentRecord::Kind::RuleResults;
    ActionProposalObject result;result.rule_id="original-rule";result.target_entity_id=value.process_entity;
    result.estimated_security_benefit=.7;result.proposal_time_ns=value.identity.evaluation_boottime_ns;result.supporting_evidence_ids={"event-1"};
    value.results.push_back(result);const auto original_work=*f.state.work.next_assessment();AssessmentPublication::Reservation prepared{};
    assert(!original_work.context_incomplete&&original.prepare(original_work,value,prepared)==AssessmentPublication::Status::Ok);
    const auto saved=*original.prepared_value(prepared);assert(!saved.context_incomplete&&!saved.results[0].require_human_override);
    AssessmentCompletionLog::Receipt receipt{};assert(log.store(saved,5'000'150,receipt)==AssessmentCompletionLog::Status::Ok);
    assert(original.cancel(prepared)); // crash boundary: result committed, analytical publication not done
    f.state.work.mark_unknown();f.replay.mark_history_uncertain();const auto work=*f.state.work.next_assessment();assert(work.context_incomplete);
    AssessmentPublication restored(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
    const auto empty=analytical_bytes(f.state.windows,f.state.registers);
    // The fresh-computation path strengthens uncertainty and cannot stand in
    // for the immutable original result; this refusal is intentional.
    assert(restored.prepare(work,saved,prepared)==AssessmentPublication::Status::Ok);
    assert(restored.prepared_value(prepared)->context_incomplete&&restored.prepared_value(prepared)->results[0].require_human_override);
    assert(restored.commit(prepared,log,receipt)==AssessmentPublication::Status::Invalid&&restored.cancel(prepared));
    assert(analytical_bytes(f.state.windows,f.state.registers)==empty);
    auto forged=receipt;forged.record_digest[0]^=1;
    assert(restored.prepare_stored(work,saved,log,forged,prepared)==AssessmentPublication::Status::Invalid);
    assert(!restored.prepared_value(prepared)&&analytical_bytes(f.state.windows,f.state.registers)==empty);
    auto changed=saved;changed.context_incomplete=true;
    assert(restored.prepare_stored(work,changed,log,receipt,prepared)==AssessmentPublication::Status::Invalid);
    assert(analytical_bytes(f.state.windows,f.state.registers)==empty);
    assert(restored.prepare_stored(work,saved,log,receipt,prepared)==AssessmentPublication::Status::Ok);
    const auto* staged=restored.prepared_value(prepared);assert(staged&&!staged->context_incomplete&&!staged->results[0].require_human_override);
    assert(staged->identity.evaluation_boottime_ns==5'000'100&&restored.commit(prepared,log,receipt)==AssessmentPublication::Status::Ok);
    assert(f.state.registers.at(value.process_entity).siblings().size()==1&&f.state.registers.at(value.process_entity).siblings()[0].timestamp_ns==5'000'100);
    assert(f.state.work.next_assessment()->context_incomplete&&f.replay.history_uncertain());
    assert(f.state.work.outstanding_assessments()==1&&f.state.owners.live_owners()==1);
    assert(restored.prepare_stored(work,saved,log,receipt,prepared)==AssessmentPublication::Status::Invalid);
}

void historical_graph_view_never_substitutes_future_exec_or_modality(){
    TempDir dir;const auto archive_cfg=EvidenceArchive::Config{dir.file("archive"),1U<<20,128,65536};
    const auto cp_cfg=ReceivingCheckpoint::Config{dir.file("checkpoint"),boot_bytes(),config().byte_limit};
    const auto journal_cfg=ReceivingJournal::Config{dir.file("journal"),boot_bytes(),64,ReceivingJournal::Format::kRecovery};
    ReceivingCheckpoint::Descriptor selected{};std::array<uint64_t,4> cuts{};
    {
        LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
        EvidenceArchive archive(archive_cfg);State state(archive);ReceivingCheckpoint checkpoint(cp_cfg);ReceivingJournal journal(journal_cfg);
        auto cut=select_cut(state,replay,archive,checkpoint,journal,5'000'000);assert(cut);selected=cut->checkpoint();
        ProtoDecoder::TrustedEvidenceKeys keys;DurableReceivingParticipant durable(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,cut);
        ReceivingStore receiving(replay,archive,state.retained,keys,durable);ReceivingStore::Receipt receipt{};
        for(size_t i=0;i<4;++i){const auto modality=i==1?TestModality::kConnect:i==3?TestModality::kFile:TestModality::kExec;
            const auto bytes=make_signed_observation(modality,i+1,keys,1'000'000,1'050'000,4343,7,9,{},0,i==2?"/tmp/future-exec":"/usr/bin/fixture");
            assert(receiving.receive_observation(bytes,5'000'100+i*100,receipt)==ReceivingStore::Outcome::kAccepted);cuts[i]=journal.next_sequence()-1;
        }
    }
    LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,20'000'000,error));
    EvidenceArchive archive(archive_cfg);State state(archive);ReceivingCheckpoint checkpoint(cp_cfg);ReceivingJournal journal(journal_cfg);
    Coordinator coordinator(config(),state.parts(),archive,replay);std::vector<uint8_t> scratch(65536);
    assert(coordinator.restore_with_admission_tail(checkpoint,selected,journal,20'000'000,scratch)==Coordinator::Status::Ok);
    const auto* first=state.work.next_assessment();assert(first&&first->producer_sequence==1);
    const auto process=state.graph.get_current_exec(first->identity)->process_entity_id;
    assert(state.graph.get_current_exec(first->identity)->immutable_revision_id=="exec-revision:v2:event-3");
    LocalV2Replay::Snapshot before{},after{};assert(replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    const auto source_bytes=[](const CausalDagEngine& graph){std::vector<uint8_t> bytes;
        const auto write=[](void* raw,std::span<const uint8_t> chunk){auto& result=*static_cast<std::vector<uint8_t>*>(raw);result.insert(result.end(),chunk.begin(),chunk.end());return true;};
        assert(graph.write_checkpoint(write,&bytes,1U<<20)==CausalDagEngine::CheckpointStatus::kOk);return bytes;
    };
    const auto original_graph=source_bytes(state.graph);CausalDagEngine historical;
    assert(coordinator.restore_graph_at_admission(checkpoint,journal,cuts[0],*first,scratch,historical)==Coordinator::Status::Ok);
    assert(historical.get_current_exec(first->identity)->immutable_revision_id=="exec-revision:v2:event-1");
    assert(historical.get_node(process)->binary_path=="/usr/bin/fixture"&&state.graph.get_node(process)->binary_path=="/tmp/future-exec");
    assert(!historical.has_node("endpoint:net:192.0.2.1:443")&&!historical.has_node("file:v1:7:1234"));
    assert(state.graph.has_node("endpoint:net:192.0.2.1:443")&&state.graph.has_node("file:v1:7:1234"));
    assert(state.graph.observation_history_status()==ObservationHistoryStatus::kIncomplete);
    BaselineB0Evaluator evaluator;const auto old_node=historical.get_node(process);assert(old_node);
    const auto old_results=evaluator.evaluate_exec(historical,*old_node,old_node->parent_node_id,"event-1",first->prepared_boottime_ns);
    assert(std::none_of(old_results.begin(),old_results.end(),[](const auto& p){return p.rule_id=="RULE-B0-02-TEMP-DIR-EXEC";}));
    const auto future_node=state.graph.get_node(process);assert(future_node);
    const auto future_results=evaluator.evaluate_exec(state.graph,*future_node,future_node->parent_node_id,"event-3",5'000'300);
    assert(std::any_of(future_results.begin(),future_results.end(),[](const auto& p){return p.rule_id=="RULE-B0-02-TEMP-DIR-EXEC";}));

    const ObservationAssessmentWork* connect=nullptr;const auto find=[](void* raw,const ObservationAssessmentWork& work)noexcept{
        if(work.producer_sequence==2){*static_cast<const ObservationAssessmentWork**>(raw)=&work;}return true;
    };
    assert(state.work.visit_work(find,&connect)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk&&connect);
    CausalDagEngine socket_context;assert(coordinator.restore_graph_at_admission(checkpoint,journal,cuts[1],*connect,scratch,socket_context)==Coordinator::Status::Ok);
    assert(socket_context.has_node("endpoint:net:192.0.2.1:443")&&!socket_context.has_node("file:v1:7:1234"));
    assert(std::any_of(socket_context.get_edges().begin(),socket_context.get_edges().end(),[&](const auto& edge){
        return edge.source==process&&edge.target=="endpoint:net:192.0.2.1:443"&&edge.edge_type==EdgeType::SocketObservation;
    }));
    assert(socket_context.get_current_exec(first->identity)->immutable_revision_id=="exec-revision:v2:event-1");
    const auto preserved=source_bytes(historical);const auto copied=*first;
    assert(coordinator.restore_graph_at_admission(checkpoint,journal,cuts[0],copied,scratch,historical)==Coordinator::Status::Invalid);
    assert(coordinator.restore_graph_at_admission(checkpoint,journal,cuts[2],*first,scratch,historical)==Coordinator::Status::Inconsistent);
    assert(coordinator.restore_graph_at_admission(checkpoint,journal,cuts[0],*first,std::span<uint8_t>(scratch).first(1),historical)==Coordinator::Status::ResourceLimit);
    assert(source_bytes(historical)==preserved&&source_bytes(state.graph)==original_graph);
    assert(replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after&&state.work.outstanding_assessments()==4);
    size_t owner_bytes{};assert(state.owners.reconcile_archive(archive,1U<<20,owner_bytes)==ReceivingOwners::Status::kOk);
    // A later selected checkpoint already contains event4's file projection.
    // Even though exec-event3 is still current, it cannot stand in for that
    // work item's original admission context after the source range is gone.
    const auto newer=select_cut(state,replay,archive,checkpoint,journal,20'000'001,2,selected);assert(newer);
    State later(archive);Coordinator later_coordinator(config(),later.parts(),archive,replay);
    const auto& d=newer->checkpoint();
    assert(later_coordinator.restore(checkpoint,d,{journal.checkpoint_cut(),journal.next_sequence(),journal.checkpoint_digest()},20'000'002,scratch)==Coordinator::Status::Ok);
    const ObservationAssessmentWork* third=nullptr;
    const auto find_third=[](void* raw,const ObservationAssessmentWork& work)noexcept{
        if(work.producer_sequence==3){*static_cast<const ObservationAssessmentWork**>(raw)=&work;}return true;
    };
    assert(later.work.visit_work(find_third,&third)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk&&third);
    assert(later_coordinator.restore_graph_at_admission(checkpoint,journal,d.journal_cut,*third,scratch,historical)==Coordinator::Status::BindingMismatch);
    assert(source_bytes(historical)==preserved);
    assert(coordinator.restore_graph_at_admission(checkpoint,journal,cuts[0],*first,scratch,historical)==Coordinator::Status::BindingMismatch);
    assert(source_bytes(historical)==preserved);
}

void completion_prefix_survives_compaction_without_losing_results(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),scratch);
    const auto first=f.admit(1,0);AssessmentCompletionLog::Receipt receipt{};
    assert(log.store(first,5'000'150,receipt)==AssessmentCompletionLog::Status::Ok);const auto first_receipt=receipt;
    const auto second=f.admit(2,log.last_completion_sequence());assert(log.store(second,5'000'250,receipt)==AssessmentCompletionLog::Status::Ok);
    const auto last=receipt;const auto count=log.stored_count(),cut=f.journal.next_sequence()-1;const auto chain=log.context_digest();
    ReceivingCheckpoint prefix({f.dir.file("completion-prefix"),boot_bytes(),1U<<20});ReceivingCheckpoint::Descriptor saved{};
    assert(log.save_checkpoint(prefix,2,5'000'300,{},saved)==AssessmentCompletionLog::Status::Ok);
    assert(saved.generation==2&&saved.journal_cut==cut&&prefix.validate(saved)==ReceivingCheckpoint::Status::kOk);
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    const auto old_selected=f.selected->checkpoint();
    f.selected=select_cut(f.state,f.replay,f.archive,f.checkpoint,f.journal,5'000'300,2,old_selected);assert(f.selected);
    assert(f.journal.first_sequence()==cut+1&&f.journal.next_sequence()==cut+1);
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
    AssessmentCompletionLog without_prefix(f.journal,*f.selected,completion_limits(),scratch);
    assert(without_prefix.status()==AssessmentCompletionLog::Status::Unknown);
    {
        AssessmentCompletionLog restored(f.journal,*f.selected,completion_limits(),scratch,prefix,saved);
        assert(restored.status()==AssessmentCompletionLog::Status::Ok&&restored.stored_count()==count&&restored.context_digest()==chain);
        const auto next=f.journal.next_sequence();
        assert(restored.store(first,5'000'310,receipt)==AssessmentCompletionLog::Status::AlreadyStored&&receipt==first_receipt&&f.journal.next_sequence()==next);
        size_t seen{};const auto visit=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt& stored){
            auto& n=*static_cast<size_t*>(raw);assert(value.identity.sequence==++n&&stored.sequence==n);return true;
        };
        assert(restored.visit_stored(visit,&seen)==AssessmentCompletionLog::Status::Ok&&seen==2);
        const auto third=f.admit(3,restored.last_completion_sequence());assert(restored.store(third,5'000'350,receipt)==AssessmentCompletionLog::Status::Ok);
        assert(restored.stored_count()==3&&f.state.work.outstanding_assessments()==3);
        ReceivingCheckpoint::Descriptor next_prefix{};
        assert(restored.save_checkpoint(prefix,3,5'000'400,saved,next_prefix)==AssessmentCompletionLog::Status::Ok);
        const auto current=f.selected->checkpoint();f.selected=select_cut(f.state,f.replay,f.archive,f.checkpoint,f.journal,5'000'400,3,current);assert(f.selected);
        AssessmentCompletionLog again(f.journal,*f.selected,completion_limits(),scratch,prefix,next_prefix);
        assert(again.status()==AssessmentCompletionLog::Status::Ok&&again.stored_count()==3);
        assert(again.store(second,5'000'410,receipt)==AssessmentCompletionLog::Status::AlreadyStored&&receipt==last);
        auto wrong=next_prefix;wrong.digest[0]^=1;
        AssessmentCompletionLog corrupt(f.journal,*f.selected,completion_limits(),scratch,prefix,wrong);
        assert(corrupt.status()!=AssessmentCompletionLog::Status::Ok&&corrupt.stored_count()==0);
        AssessmentCompletionLog rollback(f.journal,*f.selected,completion_limits(),scratch,prefix,saved);
        assert(rollback.status()!=AssessmentCompletionLog::Status::Ok&&rollback.stored_count()==0);
    }
}

void receiver_restores_committed_results_before_exposing_unfinished_work(){
    for(bool published_before_crash:{false,true}){
        CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);
        AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),result_scratch);
        AssessmentPublication publication(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
        auto value=f.admit(1,0);value.kind=AssessmentRecord::Kind::RuleResults;
        ActionProposalObject rule;rule.rule_id="recovered-rule";rule.target_entity_id=value.process_entity;
        rule.proposal_time_ns=value.identity.evaluation_boottime_ns;rule.estimated_security_benefit=.7;
        rule.supporting_evidence_ids={"event-1"};value.results.push_back(rule);
        AssessmentPublication::Reservation prepared{};
        assert(publication.prepare(*f.state.work.next_assessment(),value,prepared)==AssessmentPublication::Status::Ok);
        value=*publication.prepared_value(prepared);AssessmentCompletionLog::Receipt receipt{};
        assert(log.store(value,5'000'150,receipt)==AssessmentCompletionLog::Status::Ok);
        if(published_before_crash)assert(publication.commit(prepared,log,receipt)==AssessmentPublication::Status::Ok);
        else assert(publication.cancel(prepared));
        std::optional<AssessmentRecord::Value> unfinished;
        if(published_before_crash)unfinished=f.admit(2,receipt.commit_journal_sequence);
        LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        EvidenceArchive::RecordView pinned{};assert(f.archive.inspect(value.identity.archive,pinned)==EvidenceArchive::Status::kOk);
        assert(pinned.pins==2);
        State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
        assert(!coordinator.next_unfinished_assessment()&&restored.work.outstanding_assessments()==0);
        assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'400,
            scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
        assert(coordinator.state()==RecoveryState::Ready&&coordinator.restored_assessment_count()==1);
        const auto& reg=restored.registers.at(value.process_entity);
        assert(reg.siblings().size()==1&&reg.siblings()[0].assertion=="MALICIOUS"&&
            reg.siblings()[0].dot.sequence==1&&reg.siblings()[0].timestamp_ns==value.identity.evaluation_boottime_ns);
        assert(restored.work.outstanding_assessments()==(unfinished?2:1));
        const auto* next=coordinator.next_unfinished_assessment();
        assert(unfinished?(next&&next->producer_sequence==2):next==nullptr);
        // Completion is scheduling state, not authority to release an owner.
        assert(restored.owners.live_owners()==restored.work.outstanding_assessments());
        assert(f.archive.inspect(value.identity.archive,pinned)==EvidenceArchive::Status::kOk&&pinned.pins==2);
        assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
        RecoveryBinding downgrade{};downgrade.context=config().context;downgrade.checkpoint_generation=2;
        downgrade.journal_cut=f.journal.next_sequence()-1;assert(f.replay.inspect(downgrade.replay)==LocalV2Replay::InspectionStatus::Ok);
        ReceivingCheckpoint::Descriptor discarded{};
        assert(coordinator.save(f.checkpoint,downgrade,5'000'400,f.selected->checkpoint(),discarded)!=Coordinator::Status::Ok);
        assert(discarded.generation==0&&f.checkpoint.validate(f.selected->checkpoint())==ReceivingCheckpoint::Status::kOk);
        const auto prior=analytical_bytes(restored.windows,restored.registers);const auto end=f.journal.next_sequence();
        AssessmentCompletionLog reopened(f.journal,*f.selected,completion_limits(),result_scratch);
        AssessmentCompletionLog::Receipt retry{};assert(reopened.store(value,5'000'410,retry)==AssessmentCompletionLog::Status::AlreadyStored&&retry==receipt);
        assert(f.journal.next_sequence()==end&&analytical_bytes(restored.windows,restored.registers)==prior);
        assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'420,
            scratch,completion_limits(),result_scratch)==Coordinator::Status::Busy);
    }
}

void receiver_result_recovery_refuses_future_or_incomplete_completion(){
    for(bool incomplete:{false,true}){
        CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);
        AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),result_scratch);
        const auto value=f.admit(1,0);AssessmentCompletionLog::Receipt receipt{};
        assert(log.store(value,incomplete?5'000'150:5'000'900,receipt)==AssessmentCompletionLog::Status::Ok);
        if(incomplete){
            ReceivingJournal::Entry fragment{};assert(f.journal.read(receipt.first_journal_sequence,fragment)==ReceivingJournal::Status::kOk);
            fragment.transaction=f.journal.next_sequence();ReceivingJournal::Reservation reservation{};
            assert(f.journal.reserve(1,reservation)==ReceivingJournal::Status::kOk);uint64_t sequence{};
            assert(f.journal.append(reservation,fragment,sequence)==ReceivingJournal::Status::kOk);
            (void)f.journal.cancel(reservation);
        }
        const auto end=f.journal.next_sequence();LocalV2Replay::Snapshot before{},after{};
        assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
        assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'400,
            scratch,completion_limits(),result_scratch)!=Coordinator::Status::Ok);
        assert(coordinator.state()!=RecoveryState::Ready&&restored.work.outstanding_assessments()==0);
        assert(!coordinator.next_unfinished_assessment()&&coordinator.restored_assessment_count()==0);
        assert(restored.windows.empty()&&restored.registers.empty()&&f.journal.next_sequence()==end);
        assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
        EvidenceArchive::RecordView pin{};assert(f.archive.inspect(value.identity.archive,pin)==EvidenceArchive::Status::kOk&&pin.pins==2);
        State legacy(f.archive);Coordinator admission_only(config(),legacy.parts(),f.archive,f.replay);
        assert(admission_only.restore_with_admission_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'001'000,scratch)!=Coordinator::Status::Ok);
        assert(legacy.work.outstanding_assessments()==0);
    }
}

void completion_checkpoint_binds_prefix_and_publication_across_rotation(){
    static_assert(!std::is_default_constructible_v<Coordinator::AssessmentCut>);
    CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);
    AssessmentCompletionLog log(f.journal,*f.selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*f.selected,config().analytical,f.state.windows,f.state.registers);
    auto first=f.admit(1,0);first.kind=AssessmentRecord::Kind::RuleResults;
    ActionProposalObject rule;rule.rule_id="checkpoint-rule";rule.target_entity_id=first.process_entity;
    rule.proposal_time_ns=first.identity.evaluation_boottime_ns;rule.estimated_security_benefit=.7;
    rule.supporting_evidence_ids={"event-1"};first.results.push_back(rule);
    AssessmentPublication::Reservation prepared{};
    assert(publication.prepare(*f.state.work.next_assessment(),first,prepared)==AssessmentPublication::Status::Ok);
    first=*publication.prepared_value(prepared);AssessmentCompletionLog::Receipt first_receipt{};
    assert(log.store(first,5'000'150,first_receipt)==AssessmentCompletionLog::Status::Ok);
    assert(publication.commit(prepared,log,first_receipt)==AssessmentPublication::Status::Ok);
    ReceivingCheckpoint prefix({f.dir.file("completion-prefix"),boot_bytes(),1U<<20});
    const auto binding=[&](uint64_t generation){RecoveryBinding b{};b.context=config().context;
        b.checkpoint_generation=generation;b.journal_cut=f.journal.next_sequence()-1;
        assert(f.replay.inspect(b.replay)==LocalV2Replay::InspectionStatus::Ok);return b;};
    Coordinator source(config(),f.state.parts(),f.archive,f.replay);ReceivingCheckpoint::Descriptor second{};
    const auto before=analytical_bytes(f.state.windows,f.state.registers);
    assert(source.save_with_assessments(f.checkpoint,binding(2),5'000'200,f.selected->checkpoint(),log,publication,prefix,{},second)==Coordinator::Status::Ok);
    // An unselected new root is never automatically chosen during recovery.
    State old_state(f.archive);Coordinator old(config(),old_state.parts(),f.archive,f.replay);
    assert(old.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'210,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    assert(old.restored_assessment_count()==1&&!old.next_unfinished_assessment());
    // Selection validates both exact participants, not whichever prefix is newest.
    auto candidate=source.assessment_cut(f.checkpoint,prefix,f.journal);assert(!candidate);
    struct RootGuard{Coordinator* owner;ReceivingCheckpoint* core;ReceivingCheckpoint* prefix;ReceivingCheckpoint::Descriptor selected;};
    RootGuard root_guard{&source,&f.checkpoint,&prefix,second};
    ReceivingCheckpoint empty_prefix({f.dir.file("empty-prefix"),boot_bytes(),1U<<20});
    const auto root_selection=[](void* raw,uint64_t cut,const ReceivingJournal::Digest& digest)noexcept{
        auto& v=*static_cast<RootGuard*>(raw);return cut==v.selected.journal_cut&&digest==v.selected.digest&&
            v.owner->validates_assessment_checkpoint(*v.core,*v.prefix,v.selected);
    };
    root_guard.prefix=&empty_prefix;
    assert(f.journal.compact(second.journal_cut,second.digest,root_selection,&root_guard)!=ReceivingJournal::Status::kOk);
    assert(f.journal.checkpoint_digest()==f.selected->checkpoint().digest&&f.checkpoint.validate(f.selected->checkpoint())==ReceivingCheckpoint::Status::kOk);
    root_guard.prefix=&prefix;
    assert(f.journal.compact(second.journal_cut,second.digest,root_selection,&root_guard)==ReceivingJournal::Status::kOk);
    candidate=source.assessment_cut(f.checkpoint,prefix,f.journal);assert(candidate);
    const auto selected_prefix=candidate->prefix();
    ReceivingCheckpoint::Descriptor legacy_downgrade{};
    assert(source.save(f.checkpoint,binding(3),5'000'205,second,legacy_downgrade)!=Coordinator::Status::Ok);
    assert(!legacy_downgrade.generation&&f.checkpoint.validate(second)==ReceivingCheckpoint::Status::kOk);
    State restored(f.archive);Coordinator receiver(config(),restored.parts(),f.archive,f.replay);
    assert(receiver.restore_with_assessment_tail(f.checkpoint,second,f.journal,5'000'250,scratch,completion_limits(),result_scratch,prefix)==Coordinator::Status::Ok);
    assert(receiver.state()==RecoveryState::Ready&&receiver.restored_assessment_count()==1&&!receiver.next_unfinished_assessment());
    assert(analytical_bytes(restored.windows,restored.registers)==before);
    const auto cut=receiver.selected_cut(f.checkpoint,f.journal);const auto assessment=receiver.assessment_cut(f.checkpoint,prefix,f.journal);assert(cut&&assessment);
    assert(assessment->published_sequence()==first_receipt.commit_journal_sequence&&assessment->result_count()==1&&
        assessment->evaluation_boottime_ns()==first.identity.evaluation_boottime_ns&&assessment->context_digest()==log.context_digest());
    AssessmentCompletionLog resumed_log(f.journal,*cut,completion_limits(),result_scratch,prefix,assessment->prefix());
    assert(resumed_log.status()==AssessmentCompletionLog::Status::Ok);
    AssessmentCompletionLog wrong_snapshot(f.journal,*cut,completion_limits(),result_scratch,prefix,assessment->prefix(),5'000'201);
    assert(wrong_snapshot.status()!=AssessmentCompletionLog::Status::Ok&&wrong_snapshot.stored_count()==0);
    LocalAnalyticalCheckpoint::WindowMap unrelated_windows;LocalAnalyticalCheckpoint::RegisterMap unrelated_registers;
    AssessmentPublication unrelated(config().context,*cut,*assessment,config().analytical,unrelated_windows,unrelated_registers);
    assert(unrelated.status()!=AssessmentPublication::Status::Ok&&unrelated_windows.empty()&&unrelated_registers.empty());
    AssessmentPublication resumed(config().context,*cut,*assessment,config().analytical,restored.windows,restored.registers);
    assert(resumed.status()==AssessmentPublication::Status::Ok);
    ProtoDecoder::TrustedEvidenceKeys current_keys;DurableReceivingParticipant durable(durable_config(),restored.work,
        restored.owners,restored.historical,f.journal,f.replay,current_keys,cut);
    ReceivingStore receiving(f.replay,f.archive,restored.retained,current_keys,durable);
    auto fixture_keys=f.keys;const auto frame=make_signed_exec(2,fixture_keys);ReceivingStore::Receipt admission{};
    assert(receiving.receive_exec(frame,5'000'300,admission)==ReceivingStore::Outcome::kUnauthenticated);
    current_keys=fixture_keys;assert(receiving.receive_exec(frame,5'000'300,admission)==ReceivingStore::Outcome::kAccepted);
    const auto* unfinished=receiver.next_unfinished_assessment();assert(unfinished&&unfinished->producer_sequence==2);
    ReceivingCheckpoint::Descriptor refused{};
    assert(receiver.save_with_assessments(f.checkpoint,binding(3),5'000'310,second,resumed_log,resumed,prefix,selected_prefix,refused)==Coordinator::Status::Busy);
    assert(refused.generation==0&&f.checkpoint.validate(second)==ReceivingCheckpoint::Status::kOk&&prefix.validate(selected_prefix)==ReceivingCheckpoint::Status::kOk);
    CausalDagEngine original_input;
    assert(receiver.restore_graph_at_admission(f.checkpoint,f.journal,f.journal.next_sequence()-1,*unfinished,scratch,original_input)==Coordinator::Status::Ok);
    const auto original_exec=original_input.get_current_exec(unfinished->identity);const auto current_exec=restored.graph.get_current_exec(unfinished->identity);
    assert(original_exec&&current_exec&&!original_exec->immutable_revision_id.empty()&&
        original_exec->process_entity_id==current_exec->process_entity_id&&original_exec->immutable_revision_id==current_exec->immutable_revision_id);
    AssessmentRecord::Value next;next.identity.context=config().context;next.identity.signer=admission.signer_id;next.identity.payload=admission.payload_digest;
    next.identity.epoch=admission.producer_epoch;next.identity.sequence=admission.producer_sequence;next.identity.archive=admission.evidence;
    next.identity.revision=admission.revision;next.identity.evaluation_boottime_ns=unfinished->prepared_boottime_ns;
    next.input.base_checkpoint={second.generation,second.journal_cut,second.digest};next.input.graph_admission_cut=f.journal.next_sequence()-1;
    next.input.analytical_completion_cut=resumed_log.last_completion_sequence();next.process_entity=first.process_entity;next.kind=AssessmentRecord::Kind::NoRule;
    assert(resumed.prepare(*unfinished,next,prepared)==AssessmentPublication::Status::Ok);next=*resumed.prepared_value(prepared);
    AssessmentCompletionLog::Receipt next_receipt{};assert(resumed_log.store(next,5'000'350,next_receipt)==AssessmentCompletionLog::Status::Ok);
    assert(resumed.commit(prepared,resumed_log,next_receipt)==AssessmentPublication::Status::Ok);
    AssessmentPublication stale_resume(config().context,*cut,*assessment,config().analytical,restored.windows,restored.registers);
    assert(stale_resume.status()!=AssessmentPublication::Status::Ok);
    // A selected prefix and newer committed tail must restore together before
    // a later checkpoint can absorb that tail.
    State tail_state(f.archive);Coordinator tail_receiver(config(),tail_state.parts(),f.archive,f.replay);
    assert(tail_receiver.restore_with_assessment_tail(f.checkpoint,second,f.journal,5'000'375,scratch,completion_limits(),result_scratch,prefix)==Coordinator::Status::Ok);
    assert(tail_receiver.restored_assessment_count()==2&&!tail_receiver.next_unfinished_assessment());
    assert(analytical_bytes(tail_state.windows,tail_state.registers)==analytical_bytes(restored.windows,restored.registers));
    const auto tail_cut=tail_receiver.selected_cut(f.checkpoint,f.journal);const auto tail_assessment=tail_receiver.assessment_cut(f.checkpoint,prefix,f.journal);
    assert(tail_cut&&tail_assessment&&tail_assessment->published_sequence()==next_receipt.commit_journal_sequence&&tail_assessment->result_count()==2);
    AssessmentPublication tail_publication(config().context,*tail_cut,*tail_assessment,config().analytical,tail_state.windows,tail_state.registers);
    assert(tail_publication.status()==AssessmentPublication::Status::Ok&&tail_publication.context_digest()==resumed_log.context_digest());
    ReceivingCheckpoint::Descriptor third{};
    assert(receiver.save_with_assessments(f.checkpoint,binding(3),5'000'400,second,resumed_log,resumed,prefix,selected_prefix,third)==Coordinator::Status::Ok);
    root_guard.owner=&receiver;root_guard.selected=third;assert(f.journal.compact(third.journal_cut,third.digest,root_selection,&root_guard)==ReceivingJournal::Status::kOk);
    const auto final_cut=receiver.assessment_cut(f.checkpoint,prefix,f.journal);assert(final_cut&&final_cut->result_count()==2);
    State again(f.archive);Coordinator reopened(config(),again.parts(),f.archive,f.replay);
    assert(reopened.restore_with_assessment_tail(f.checkpoint,third,f.journal,5'000'450,scratch,completion_limits(),result_scratch,prefix)==Coordinator::Status::Ok);
    assert(reopened.restored_assessment_count()==2&&!reopened.next_unfinished_assessment());
    assert(analytical_bytes(again.windows,again.registers)==analytical_bytes(restored.windows,restored.registers));
    assert(again.registers.at(first.process_entity).siblings().size()==1&&again.registers.at(first.process_entity).siblings()[0].dot.sequence==1);
    const auto last=reopened.selected_cut(f.checkpoint,f.journal);assert(last);
    AssessmentCompletionLog final_log(f.journal,*last,completion_limits(),result_scratch,prefix,final_cut->prefix());
    const auto end=f.journal.next_sequence();AssessmentCompletionLog::Receipt retry{};
    assert(final_log.store(first,5'000'460,retry)==AssessmentCompletionLog::Status::AlreadyStored&&retry==first_receipt&&f.journal.next_sequence()==end);
    LocalV2Replay::Snapshot snapshot{},unchanged{};assert(f.replay.inspect(snapshot)==LocalV2Replay::InspectionStatus::Ok);
    State missing(f.archive);Coordinator no_prefix(config(),missing.parts(),f.archive,f.replay);
    assert(no_prefix.restore_with_assessment_tail(f.checkpoint,third,f.journal,5'000'470,scratch,completion_limits(),result_scratch)!=Coordinator::Status::Ok);
    assert(no_prefix.state()!=RecoveryState::Ready&&missing.work.outstanding_assessments()==0);
    State legacy(f.archive);Coordinator admission_only(config(),legacy.parts(),f.archive,f.replay);
    assert(admission_only.restore_with_admission_tail(f.checkpoint,third,f.journal,5'000'470,scratch)!=Coordinator::Status::Ok&&legacy.work.outstanding_assessments()==0);
    State mismatched(f.archive);Coordinator wrong(config(),mismatched.parts(),f.archive,f.replay);
    assert(wrong.restore_with_assessment_tail(f.checkpoint,third,f.journal,5'000'470,scratch,completion_limits(),result_scratch,empty_prefix)!=Coordinator::Status::Ok);
    assert(mismatched.work.outstanding_assessments()==0&&wrong.state()!=RecoveryState::Ready);
    assert(f.replay.inspect(unchanged)==LocalV2Replay::InspectionStatus::Ok&&snapshot==unchanged);
    EvidenceArchive::RecordView pin{};assert(f.archive.inspect(first.identity.archive,pin)==EvidenceArchive::Status::kOk&&pin.pins==2);
}

void combined_completion_checkpoint_survives_writer_exit_and_sigkill(){
    for(bool killed:{false,true}){
        TempDir dir;struct Expected{ReceivingCheckpoint::Descriptor root,prefix;ReceivingStore::Receipt admission;AssessmentCompletionLog::Receipt completion;};
        static_assert(std::is_trivially_copyable_v<Expected>);int pipefd[2]{};assert(::pipe(pipefd)==0);
        const auto child=::fork();assert(child>=0);
        if(child==0){
            ::close(pipefd[0]);Expected expected{};
            {
                LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
                EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});State state(archive);
                ReceivingCheckpoint core({dir.file("checkpoint"),boot_bytes(),config().byte_limit});
                ReceivingCheckpoint prefix({dir.file("prefix"),boot_bytes(),1U<<20});
                ReceivingJournal journal({dir.file("journal"),boot_bytes(),256,ReceivingJournal::Format::kRecovery});
                auto selected=select_cut(state,replay,archive,core,journal,5'000'000);assert(selected);
                ProtoDecoder::TrustedEvidenceKeys keys;const auto frame=make_signed_exec(1,keys);
                DurableReceivingParticipant durable(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
                ReceivingStore receiving(replay,archive,state.retained,keys,durable);
                assert(receiving.receive_exec(frame,5'000'100,expected.admission)==ReceivingStore::Outcome::kAccepted);
                const auto& admission=expected.admission;const auto* work=state.work.next_assessment();assert(work);
                AssessmentRecord::Value value;value.identity.context=config().context;value.identity.signer=admission.signer_id;value.identity.payload=admission.payload_digest;
                value.identity.epoch=admission.producer_epoch;value.identity.sequence=admission.producer_sequence;value.identity.archive=admission.evidence;
                value.identity.revision=admission.revision;value.identity.evaluation_boottime_ns=work->prepared_boottime_ns;
                const auto& base=selected->checkpoint();value.input.base_checkpoint={base.generation,base.journal_cut,base.digest};
                value.input.graph_admission_cut=journal.next_sequence()-1;value.process_entity=state.graph.get_current_exec(work->identity)->process_entity_id;
                value.kind=AssessmentRecord::Kind::RuleResults;ActionProposalObject rule;rule.rule_id="process-reopen-rule";rule.target_entity_id=value.process_entity;
                rule.proposal_time_ns=value.identity.evaluation_boottime_ns;rule.estimated_security_benefit=.7;rule.supporting_evidence_ids={"event-1"};value.results.push_back(rule);
                std::vector<uint8_t> scratch(65536);AssessmentCompletionLog log(journal,*selected,completion_limits(),scratch);
                AssessmentPublication publication(config().context,*selected,config().analytical,state.windows,state.registers);
                AssessmentPublication::Reservation prepared{};assert(publication.prepare(*work,value,prepared)==AssessmentPublication::Status::Ok);
                value=*publication.prepared_value(prepared);assert(log.store(value,5'000'150,expected.completion)==AssessmentCompletionLog::Status::Ok);
                assert(publication.commit(prepared,log,expected.completion)==AssessmentPublication::Status::Ok);
                Coordinator coordinator(config(),state.parts(),archive,replay);RecoveryBinding binding{};binding.context=config().context;binding.checkpoint_generation=2;
                binding.journal_cut=journal.next_sequence()-1;assert(replay.inspect(binding.replay)==LocalV2Replay::InspectionStatus::Ok);
                assert(coordinator.save_with_assessments(core,binding,5'000'200,base,log,publication,prefix,{},expected.root)==Coordinator::Status::Ok);
                struct Select{Coordinator* owner;ReceivingCheckpoint* core;ReceivingCheckpoint* prefix;ReceivingCheckpoint::Descriptor root;};Select selection{&coordinator,&core,&prefix,expected.root};
                const auto guard=[](void* raw,uint64_t cut,const ReceivingJournal::Digest& digest)noexcept{
                    auto& c=*static_cast<Select*>(raw);return cut==c.root.journal_cut&&digest==c.root.digest&&c.owner->validates_assessment_checkpoint(*c.core,*c.prefix,c.root);
                };
                assert(journal.compact(binding.journal_cut,expected.root.digest,guard,&selection)==ReceivingJournal::Status::kOk);
                const auto checkpointed=coordinator.assessment_cut(core,prefix,journal);assert(checkpointed);expected.prefix=checkpointed->prefix();
                assert(::write(pipefd[1],&expected,sizeof(expected))==static_cast<ssize_t>(sizeof(expected)));
                if(killed){::raise(SIGKILL);::_exit(99);}
            }
            ::_exit(0);
        }
        ::close(pipefd[1]);Expected expected{};size_t received{};
        while(received<sizeof(expected)){const auto n=::read(pipefd[0],reinterpret_cast<uint8_t*>(&expected)+received,sizeof(expected)-received);assert(n>0);received+=static_cast<size_t>(n);}
        ::close(pipefd[0]);int status{};assert(::waitpid(child,&status,0)==child);
        assert(killed?(WIFSIGNALED(status)&&WTERMSIG(status)==SIGKILL):(WIFEXITED(status)&&WEXITSTATUS(status)==0));
        LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,20'000'000,error));
        LocalV2Replay::Snapshot before{},after{};assert(replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});assert(archive.status()==EvidenceArchive::Status::kOk&&archive.recovered_pinned_records()==1);
        ReceivingCheckpoint core({dir.file("checkpoint"),boot_bytes(),config().byte_limit});ReceivingCheckpoint prefix({dir.file("prefix"),boot_bytes(),1U<<20});
        ReceivingJournal journal({dir.file("journal"),boot_bytes(),256,ReceivingJournal::Format::kRecovery});State restored(archive);
        Coordinator coordinator(config(),restored.parts(),archive,replay);std::vector<uint8_t> scratch(65536),results(65536);
        assert(coordinator.restore_with_assessment_tail(core,expected.root,journal,20'000'000,scratch,completion_limits(),results,prefix)==Coordinator::Status::Ok);
        assert(coordinator.state()==RecoveryState::Ready&&coordinator.restored_assessment_count()==1&&!coordinator.next_unfinished_assessment());
        assert(restored.work.outstanding_assessments()==1&&restored.owners.live_owners()==1);
        const auto* owned=restored.work.next_assessment();assert(owned&&owned->producer_sequence==1&&owned->prepared_boottime_ns==5'000'100);
        const auto& reg=restored.registers.at(restored.graph.get_current_exec(owned->identity)->process_entity_id);
        assert(reg.siblings().size()==1&&reg.siblings()[0].assertion=="MALICIOUS"&&reg.siblings()[0].dot.sequence==1&&reg.siblings()[0].timestamp_ns==5'000'100);
        EvidenceArchive::RecordView pinned{};assert(archive.inspect(expected.admission.evidence,pinned)==EvidenceArchive::Status::kOk&&pinned.pins==2);
        assert(replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after&&replay.history_uncertain());
        const auto selected=coordinator.selected_cut(core,journal);const auto assessment=coordinator.assessment_cut(core,prefix,journal);assert(selected&&assessment&&assessment->prefix()==expected.prefix);
        ProtoDecoder::TrustedEvidenceKeys keys;auto original_keys=keys;const auto retry=make_signed_exec(1,original_keys);
        DurableReceivingParticipant durable(durable_config(),restored.work,restored.owners,restored.historical,journal,replay,keys,selected);
        assert(durable.status()==AdmissionParticipant::Status::kOk);ReceivingStore receiving(replay,archive,restored.retained,keys,durable);ReceivingStore::Receipt receipt{};
        assert(receiving.receive_exec(retry,20'000'001,receipt)==ReceivingStore::Outcome::kUnauthenticated);
        keys=original_keys;assert(receiving.receive_exec(retry,20'000'002,receipt)==ReceivingStore::Outcome::kDuplicate&&restored.work.outstanding_assessments()==1);
        const auto fresh=make_signed_observation(TestModality::kExec,2,keys,21'250'000,21'250'001,4343,7,9,{},20'000'000);
        const auto parsed=ProtoDecoder::parse_and_verify_evidence_object(fresh.data(),fresh.size(),keys);
        assert(parsed&&(*parsed)->exec_payload&&(*parsed)->exec_payload->birth_time_ns<=(*parsed)->exec_payload->event_time_ns);
        assert(receiving.receive_exec(fresh,25'000'000,receipt)==ReceivingStore::Outcome::kAccepted);
        assert(restored.work.outstanding_assessments()==2&&coordinator.next_unfinished_assessment()->producer_sequence==2);
        assert(archive.inspect(expected.admission.evidence,pinned)==EvidenceArchive::Status::kOk&&pinned.pins==2);
    }
}

void failed_commit_preserves_unknown_work_owner(){
    TempDir dir;const auto child=::fork();assert(child>=0);
    if(child==0){
        LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
        EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});State state(archive);
        ReceivingCheckpoint checkpoint({dir.file("checkpoint"),boot_bytes(),config().byte_limit});
        ReceivingJournal journal({dir.file("journal"),boot_bytes(),16,ReceivingJournal::Format::kRecovery});
        ProtoDecoder::TrustedEvidenceKeys keys;const auto bytes=make_signed_observation(TestModality::kFile,1,keys);
        auto selected=select_cut(state,replay,archive,checkpoint,journal,5'000'001);assert(selected);
        DurableReceivingParticipant durable(durable_config(),state.work,state.owners,state.historical,journal,replay,keys,selected);
        auto verified=ProtoDecoder::parse_and_verify_evidence_object(bytes.data(),bytes.size(),keys);assert(verified);
        EvidenceArchive::Reservation ar{};assert(archive.prepare(bytes,1'100'000,ar)==EvidenceArchive::Status::kOk);
        EvidenceArchive::ArchiveRef ref{};assert(archive.describe_pending(ar,ref)==EvidenceArchive::Status::kOk);
        RetainedState::EvidenceRef evidence{};evidence.append_log_offset=ref.absolute_offset;evidence.archive_generation=ref.generation;
        evidence.length=ref.length;evidence.digest=ref.digest;evidence.producer_epoch=7;evidence.sequence=1;
        AdmissionParticipant::Reservation reservation{};
        assert(durable.prepare_observation(*verified,evidence,5'000'002,reservation)==AdmissionParticipant::Status::kOk);
        const auto signer=hash_bytes(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(keys.begin()->first.data()),keys.begin()->first.size()));
        auto ticket=replay.prepare(signer,kBoot,7,1,hash_bytes((*verified)->raw_payload),5'000'002);assert(ticket.ticket);
        assert(archive.commit(ar,ref)==EvidenceArchive::Status::kOk);
        assert(durable.commit_observation(*verified,reservation,{})==AdmissionParticipant::Status::kOk);
        assert(replay.commit(*ticket.ticket));
        struct rlimit limit{};assert(::getrlimit(RLIMIT_FSIZE,&limit)==0);limit.rlim_cur=512;
        assert(::signal(SIGXFSZ,SIG_IGN)!=SIG_ERR&&::setrlimit(RLIMIT_FSIZE,&limit)==0);
        assert(!durable.finalize_observation(reservation));durable.cancel_exec(reservation);
        assert(durable.status()==AdmissionParticipant::Status::kUnknown&&state.work.outstanding_assessments()==0);
        EvidenceArchive::RecordView record{};assert(archive.inspect(ref,record)==EvidenceArchive::Status::kOk&&record.pins==1);
        assert(state.owners.live_owners()==1&&replay.history_uncertain());
        ::_exit(0);
    }
    int status{};assert(::waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);
    EvidenceArchive archive({dir.file("archive"),1U<<20,128,65536});
    assert(archive.status()==EvidenceArchive::Status::kOk&&archive.recovered_pinned_records()==1);
}

void unproved_owner_release_never_consumes_work_or_pins(){
    CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);
    const auto value=f.admit(1,0);const auto admission_sequence=f.journal.next_sequence()-1;
    ReceivingJournal::Entry release{},acquisition{};
    assert(f.journal.read(admission_sequence,release)==ReceivingJournal::Status::kOk);
    assert(f.journal.read(admission_sequence-1,acquisition)==ReceivingJournal::Status::kOk);
    release.kind=ReceivingJournal::Kind::kOwnerPinsTransition;
    release.transaction=f.journal.next_sequence();release.owner=ReceivingJournal::Owner::kAssessmentWork;
    release.owner_id=acquisition.owner_id;
    release.pin_transition.operation=ReceivingJournal::Entry::PinTransition::Operation::kRelease;
    release.pin_transition.expected_pins=2;release.pin_transition.resulting_pins=1;
    release.pin_transition.cause_sequence=admission_sequence; // Admission is not completed assessment.
    release.pin_transition.cause_digest.fill(33);
    release.pin_transition.previous_sequence=admission_sequence-1;
    release.pin_transition.transition_boottime_ns=5'000'300;
    ReceivingJournal::Reservation reserved{};uint64_t sequence{};
    assert(f.journal.reserve(1,reserved)==ReceivingJournal::Status::kOk);
    assert(f.journal.append(reserved,release,sequence)==ReceivingJournal::Status::kOk);
    const auto file_bytes=[](const std::string& path){std::ifstream input(path,std::ios::binary);assert(input);return std::vector<char>((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());};
    const auto archive_hash=file_bytes(f.dir.file("archive")),journal_hash=file_bytes(f.dir.file("journal"));
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    State restored(f.archive);Coordinator recovery(config(),restored.parts(),f.archive,f.replay);
    const auto status=recovery.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'400,scratch,completion_limits(),result_scratch);
    std::cerr<<"unproved_owner_release_status="<<static_cast<unsigned>(status)<<"\n";
    assert(status!=Coordinator::Status::Ok&&recovery.state()!=RecoveryState::Ready);
    EvidenceArchive::RecordView record{};
    assert(f.archive.inspect(value.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==2);
    assert(file_bytes(f.dir.file("archive"))==archive_hash&&file_bytes(f.dir.file("journal"))==journal_hash);
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
    assert(restored.work.outstanding_assessments()==0);
}

void malformed_owner_release_proofs_preserve_archive(){
    for(int fault=0;fault<10;++fault){
        CompletionFixture f;std::vector<uint8_t> scratch(65536),result_scratch(65536);
        const auto admitted=f.admit(1,0);const auto admission_seq=f.journal.next_sequence()-1;
        ReceivingJournal::Entry release{},acquisition{};
        assert(f.journal.read(admission_seq,release)==ReceivingJournal::Status::kOk);
        assert(f.journal.read(admission_seq-1,acquisition)==ReceivingJournal::Status::kOk);
        State computed(f.archive);Coordinator computation(config(),computed.parts(),f.archive,f.replay);
        assert(computation.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
        auto cut=computation.selected_cut(f.checkpoint,f.journal);auto publication_cut=computation.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(cut&&publication_cut);
        AssessmentCompletionLog log(f.journal,*cut,completion_limits(),result_scratch);
        AssessmentPublication publication(config().context,*cut,*publication_cut,config().analytical,computed.windows,computed.registers);
        BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value value;
        const auto* work=computation.next_unfinished_assessment();assert(work);
        assert(computation.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,5'000'300,value)==Coordinator::Status::Ok);
        ReceivingJournal::Entry cause{};assert(f.journal.read(log.last_completion_sequence(),cause)==ReceivingJournal::Status::kOk);
        release.kind=ReceivingJournal::Kind::kOwnerPinsTransition;release.transaction=f.journal.next_sequence();
        release.owner=ReceivingJournal::Owner::kAssessmentWork;release.owner_id=acquisition.owner_id;
        auto& pin=release.pin_transition;pin.operation=ReceivingJournal::Entry::PinTransition::Operation::kRelease;
        pin.expected_pins=2;pin.resulting_pins=1;pin.cause_sequence=log.last_completion_sequence();
        pin.cause_digest=cause.result_completion.record_digest;pin.previous_sequence=admission_seq-1;pin.transition_boottime_ns=5'000'400;
        if(fault==0)pin.cause_digest[0]^=1;
        if(fault==1)release.signer[0]^=1;
        if(fault==2)++release.revision.generation;
        if(fault==3)pin.previous_sequence=admission_seq;
        if(fault==4)pin.previous_sequence=0;
        if(fault==5)pin.transition_boottime_ns=5'000'200;
        if(fault==6)release.owner=ReceivingJournal::Owner::kConflict;
        if(fault==7){pin.operation=ReceivingJournal::Entry::PinTransition::Operation::kAcquire;pin.resulting_pins=3;}
        if(fault==9)++release.observed_boottime_ns;
        ReceivingJournal::Reservation reserved{};uint64_t seq{};
        assert(f.journal.reserve(fault==8?2:1,reserved)==ReceivingJournal::Status::kOk);
        assert(f.journal.append(reserved,release,seq)==ReceivingJournal::Status::kOk);
        if(fault==8){release.transaction=f.journal.next_sequence();assert(f.journal.append(reserved,release,seq)==ReceivingJournal::Status::kOk);}
        const auto bytes=[](const std::string& path){std::ifstream input(path,std::ios::binary);assert(input);return std::vector<char>((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());};
        const auto archive_before=bytes(f.dir.file("archive")),journal_before=bytes(f.dir.file("journal"));
        LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
        State restored(f.archive);Coordinator recovery(config(),restored.parts(),f.archive,f.replay);
        const auto status=recovery.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'500,scratch,completion_limits(),result_scratch);
        std::cerr<<"malformed_owner_release_fault="<<fault<<" status="<<static_cast<unsigned>(status)<<"\n";
        assert(status!=Coordinator::Status::Ok&&recovery.state()!=RecoveryState::Ready&&restored.work.outstanding_assessments()==0);
        EvidenceArchive::RecordView record{};assert(f.archive.inspect(admitted.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==2);
        assert(bytes(f.dir.file("archive"))==archive_before&&bytes(f.dir.file("journal"))==journal_before);
        assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&after==before);
    }
}

void completed_exit_release_preserves_exact_history(bool check_live_projection){
    CompletionFixture f(512);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    Coordinator coordinator(config(),f.state.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'000,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,f.state.windows,f.state.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;
    const auto admitted=f.admit(1,0);
    const auto* exec=coordinator.next_unfinished_assessment();assert(exec);
    const auto identity=exec->identity;
    const auto entity=f.state.graph.get_current_exec(identity);assert(entity);
    AssessmentRecord::Value result;
    assert(coordinator.assess_and_complete(f.journal,log,publication,*exec,nullptr,b0,cf,independence,5'000'200,result)==Coordinator::Status::Ok);
    assert(coordinator.release_completed_assessment_owner(f.journal,*exec,5'000'250)==Coordinator::Status::Ok);
    assert(f.state.graph.node_count()==1); // Completion alone must not invent an exit.
    const auto exit_frame=make_signed_observation(TestModality::kExit,2,f.keys);
    ReceivingStore::Receipt exit_receipt{};
    assert(f.receiving->receive_observation(exit_frame,5'000'300,exit_receipt)==ReceivingStore::Outcome::kAccepted);
    const auto* exit=coordinator.next_unfinished_assessment();assert(exit&&exit->producer_sequence==2);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*exit,nullptr,b0,cf,independence,5'000'400,result)==Coordinator::Status::Ok);
    assert(result.kind==AssessmentRecord::Kind::LifecycleState);
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    assert(coordinator.release_completed_assessment_owner(f.journal,*exit,5'000'450)==Coordinator::Status::Ok);
    assert(f.state.work.outstanding_assessments()==0&&f.state.owners.live_owners()==0);
    if(check_live_projection){
        std::cerr<<"completed_exit_live_nodes="<<f.state.graph.node_count()<<"\n";
        assert(f.state.graph.node_count()==0&&!f.state.graph.get_current_exec(identity));
    }
    RetainedState::RevisionView revision{};
    assert(f.state.retained.resolve(admitted.identity.revision,revision)==RetainedState::Status::kOk);
    const auto original_anchor=revision.anchor;
    const auto original_generation=revision.generation;
    std::vector<uint8_t> retained_frame(65536);size_t retained_length{};
    assert(f.archive.read_into(admitted.identity.archive,retained_frame,retained_length)==EvidenceArchive::Status::kOk);
    retained_frame.resize(retained_length);
    assert(retained_frame==make_signed_exec(1,f.keys));
    // An ordinary restore caller still cannot stage this unpinned exit.
    static_assert(!std::is_default_constructible_v<RuntimeReceivingParticipant::CommittedReleaseProof>);
    EvidenceArchive::RecordView released_record{};
    assert(f.archive.inspect(exit_receipt.evidence,released_record)==EvidenceArchive::Status::kOk&&released_record.pins==0);
    struct EncodedWork {std::vector<uint8_t> bytes;size_t offset{};} encoded;
    const auto write=[](void* raw,std::span<const uint8_t> data){auto& e=*static_cast<EncodedWork*>(raw);e.bytes.insert(e.bytes.end(),data.begin(),data.end());return true;};
    assert(f.state.work.write_work_checkpoint(5'000'450,write,&encoded,65536)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk);
    const auto read=[](void* raw,std::span<uint8_t> data){auto& e=*static_cast<EncodedWork*>(raw);if(data.size()>e.bytes.size()-e.offset)return false;std::copy_n(e.bytes.data()+e.offset,data.size(),data.data());e.offset+=data.size();return true;};
    const auto verify=[](void*,std::span<const uint8_t>,std::string_view,std::optional<VerifiedEvidence>&){return false;};
    State strict(f.archive);RuntimeReceivingParticipant::RestoreReservation token{};
    assert(strict.work.prepare_work_restore(read,&encoded,encoded.bytes.size(),5'000'500,scratch,verify,nullptr,token)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk);
    auto verified=ProtoDecoder::parse_and_verify_evidence_object(exit_frame.data(),exit_frame.size(),f.keys);assert(verified);
    RetainedState::EvidenceRef unpinned{};unpinned.append_log_offset=exit_receipt.evidence.absolute_offset;
    unpinned.archive_generation=exit_receipt.evidence.generation;unpinned.length=exit_receipt.evidence.length;
    unpinned.digest=exit_receipt.evidence.digest;unpinned.producer_epoch=exit_receipt.producer_epoch;unpinned.sequence=2;
    assert(strict.work.restore_admitted_work(token,*verified,unpinned,{},5'000'300)==RuntimeReceivingParticipant::WorkCheckpointStatus::kStaleReference);
    assert(strict.work.cancel_work_restore(token)==RuntimeReceivingParticipant::WorkCheckpointStatus::kOk);
    State reloaded(f.archive);Coordinator recovered(config(),reloaded.parts(),f.archive,f.replay);
    const auto restored_status=recovered.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'500,scratch,completion_limits(),result_scratch);
    std::cerr<<"exit_recovery_status="<<static_cast<unsigned>(restored_status)<<"\n";
    assert(restored_status==Coordinator::Status::Ok);
    std::cerr<<"completed_exit_recovered_nodes="<<reloaded.graph.node_count()<<"\n";
    assert(reloaded.graph.node_count()==0&&!reloaded.graph.get_current_exec(identity));
    assert(reloaded.work.outstanding_assessments()==0&&reloaded.owners.live_owners()==0);
    assert(recovered.restored_assessment_count()==2&&!recovered.next_unfinished_assessment());
    assert(reloaded.retained.resolve(admitted.identity.revision,revision)==RetainedState::Status::kOk);
    assert(revision.anchor==original_anchor&&revision.generation==original_generation);
    RetainedState::LifetimeView lifetime{};
    assert(reloaded.retained.inspect_lifetime(original_anchor,lifetime)==RetainedState::Status::kOk);
    assert(lifetime.has_verified_exit&&lifetime.verified_exit_boottime_ns==1'300'000);
    assert(reloaded.retained.live_lifetimes()==1&&reloaded.retained.live_revisions()==1);
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
}

void completed_exit_release_keeps_protected_context(bool queued_context){
    CompletionFixture f(512);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    Coordinator coordinator(config(),f.state.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'000,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,f.state.windows,f.state.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;
    const auto admitted=f.admit(1,0);const auto* exec=coordinator.next_unfinished_assessment();assert(exec);
    const auto identity=exec->identity;const auto current=f.state.graph.get_current_exec(identity);assert(current);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*exec,nullptr,b0,cf,independence,5'000'200,result)==Coordinator::Status::Ok);
    assert(coordinator.release_completed_assessment_owner(f.journal,*exec,5'000'250)==Coordinator::Status::Ok);
    const auto exit_frame=make_signed_observation(TestModality::kExit,2,f.keys,1'000'000,1'050'000,4343,7,9,{},200'000);
    ReceivingStore::Receipt exit_receipt{},pending_receipt{};
    assert(f.receiving->receive_observation(exit_frame,5'000'300,exit_receipt)==ReceivingStore::Outcome::kAccepted);
    const auto* exit=coordinator.next_unfinished_assessment();assert(exit&&exit->producer_sequence==2);
    if(queued_context){
        // A child may still need its exact parent after the parent's exit.
        const auto child=make_signed_observation(TestModality::kExec,3,f.keys,1'000'000,1'050'000,4343,7,9,{},200'000,"/usr/bin/child",true);
        const auto child_outcome=f.receiving->receive_observation(child,5'000'350,pending_receipt);
        std::cerr<<"protected_child_admission="<<static_cast<unsigned>(child_outcome)<<"\n";
        assert(child_outcome==ReceivingStore::Outcome::kAccepted);
    }else assert(f.state.retained.pin(admitted.identity.revision,RetainedState::PinKind::kConflict)==RetainedState::Status::kOk);
    std::unique_ptr<Coordinator::AssessmentInput> original;
    assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*exit,scratch,completion_limits(),result_scratch,original)==Coordinator::Status::Ok);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*exit,original.get(),b0,cf,independence,5'000'400,result)==Coordinator::Status::Ok);
    assert(coordinator.release_completed_assessment_owner(f.journal,*exit,5'000'450)==Coordinator::Status::Ok);
    assert(f.state.graph.has_node(current->process_entity_id)&&f.state.graph.get_current_exec(identity));
    RetainedState::RevisionView revision{};
    assert(f.state.retained.resolve(admitted.identity.revision,revision)==RetainedState::Status::kOk);
    if(queued_context){
        assert(f.state.work.outstanding_assessments()==1&&f.state.owners.live_owners()==1);
        State reloaded(f.archive);Coordinator recovered(config(),reloaded.parts(),f.archive,f.replay);
        assert(recovered.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'500,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
        assert(reloaded.graph.has_node(current->process_entity_id)&&reloaded.graph.get_current_exec(identity));
        const auto* pending=recovered.next_unfinished_assessment();assert(pending&&pending->producer_sequence==3);
        assert(pending->identity.host_pid==4343&&pending->identity.cgroup_uuid=="43");
        assert(pending->evidence.digest==pending_receipt.evidence.digest&&recovered.restored_assessment_count()==2);
        assert(reloaded.work.outstanding_assessments()==1&&reloaded.owners.live_owners()==1);
        assert(reloaded.retained.resolve(admitted.identity.revision,revision)==RetainedState::Status::kOk);
    }else{
        // This component control adds no journaled owner and makes no claim of
        // recovering unresolved conflict ownership; that remains Task2.6 work.
        assert(f.state.retained.release(admitted.identity.revision,RetainedState::PinKind::kConflict)==RetainedState::Status::kOk);
    }
}

ReceivingJournal::Entry stage_unapplied_work_release(Coordinator& coordinator,
    ReceivingJournal& journal,EvidenceArchive& archive,const ObservationAssessmentWork& work){
    struct Release {Coordinator* coordinator;ReceivingJournal* journal;const ObservationAssessmentWork* work;bool called{};Coordinator::Status status{Coordinator::Status::Invalid};} release{&coordinator,&journal,&work};
    const auto inspect=[](void* raw,const EvidenceArchive::RecordView&){
        auto& r=*static_cast<Release*>(raw);
        if(!r.called){r.called=true;r.status=r.coordinator->release_completed_assessment_owner(*r.journal,*r.work,5'000'350);}
        return true;
    };
    assert(archive.visit_committed(inspect,&release)==EvidenceArchive::Status::kOk);
    assert(release.called&&release.status==Coordinator::Status::Unknown&&coordinator.state()==RecoveryState::Unknown);
    ReceivingJournal::Entry row{};
    assert(journal.read(journal.next_sequence()-1,row)==ReceivingJournal::Status::kOk);
    assert(row.kind==ReceivingJournal::Kind::kOwnerPinsTransition&&row.pin_transition.operation==ReceivingJournal::Entry::PinTransition::Operation::kRelease);
    return row;
}

void deferred_pin_commit_applies_once_and_allows_fresh_control(bool unaccounted_pin){
    CompletionFixture f(512);std::vector<uint8_t> scratch(65536),result_scratch(65536);const auto admitted=f.admit(1,0);
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;
    const auto* work=coordinator.next_unfinished_assessment();assert(work);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::Ok);
    const auto release=stage_unapplied_work_release(coordinator,f.journal,f.archive,*work);
    if(unaccounted_pin)assert(f.archive.pin(admitted.identity.archive)==EvidenceArchive::Status::kOk);
    EvidenceArchive::RecordView record{};
    assert(f.archive.inspect(admitted.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==(unaccounted_pin?3U:2U));
    const auto bytes=[](const std::string& path){std::ifstream input(path,std::ios::binary);assert(input);return std::vector<uint8_t>{std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>()};};
    const auto archive_before=bytes(f.dir.file("archive")),journal_before=bytes(f.dir.file("journal"));
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    State reloaded(f.archive);Coordinator recovery(config(),reloaded.parts(),f.archive,f.replay);
    const auto status=recovery.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'500,scratch,completion_limits(),result_scratch);
    std::cerr<<"deferred_pin_recovery_status="<<static_cast<unsigned>(status)<<" unaccounted="<<unaccounted_pin<<"\n";
    if(unaccounted_pin){
        assert(status!=Coordinator::Status::Ok&&recovery.state()!=RecoveryState::Ready);
        assert(bytes(f.dir.file("archive"))==archive_before&&bytes(f.dir.file("journal"))==journal_before);
        assert(f.archive.inspect(admitted.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==3);
        assert(reloaded.work.outstanding_assessments()==0);
        assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
        return;
    }
    assert(status==Coordinator::Status::Ok&&recovery.state()==RecoveryState::Ready);
    assert(f.archive.inspect(admitted.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==release.pin_transition.resulting_pins&&record.pins==1);
    assert(reloaded.work.outstanding_assessments()==0&&reloaded.owners.live_owners()==0&&recovery.restored_assessment_count()==1);
    RetainedState::RevisionView revision{};assert(reloaded.retained.resolve(admitted.identity.revision,revision)==RetainedState::Status::kOk);
    std::vector<uint8_t> signed_bytes(65536);size_t length{};
    assert(f.archive.read_into(admitted.identity.archive,signed_bytes,length)==EvidenceArchive::Status::kOk);
    signed_bytes.resize(length);assert(signed_bytes==make_signed_exec(1,f.keys));
    State repeated(f.archive);Coordinator retry(config(),repeated.parts(),f.archive,f.replay);
    assert(retry.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'550,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    assert(retry.restored_assessment_count()==1&&repeated.work.outstanding_assessments()==0);
    assert(f.archive.inspect(admitted.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==1);
    assert(bytes(f.dir.file("journal"))==journal_before&&f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
    auto resumed=recovery.selected_cut(f.checkpoint,f.journal);auto resumed_cut=recovery.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(resumed&&resumed_cut);
    AssessmentCompletionLog resumed_log(f.journal,*resumed,completion_limits(),result_scratch);
    AssessmentPublication resumed_publication(config().context,*resumed,*resumed_cut,config().analytical,reloaded.windows,reloaded.registers);
    // A new admission writer must not bypass the required recovered-tail checkpoint.
    {DurableReceivingParticipant blocked(durable_config(),reloaded.work,reloaded.owners,reloaded.historical,f.journal,f.replay,f.keys,resumed);
        assert(blocked.status()==AdmissionParticipant::Status::kUnknown);}
    ReceivingCheckpoint prefix({f.dir.file("completion-prefix"),boot_bytes(),1U<<20});
    RecoveryBinding binding{};binding.context=config().context;binding.checkpoint_generation=2;binding.journal_cut=f.journal.next_sequence()-1;
    assert(f.replay.inspect(binding.replay)==LocalV2Replay::InspectionStatus::Ok);
    ReceivingCheckpoint::Descriptor next_root{};
    assert(recovery.save_with_assessments(f.checkpoint,binding,5'000'560,f.selected->checkpoint(),resumed_log,resumed_publication,prefix,{},next_root)==Coordinator::Status::Ok);
    struct Selection {Coordinator* coordinator;ReceivingCheckpoint* checkpoint;ReceivingCheckpoint* prefix;ReceivingCheckpoint::Descriptor root;} selection{&recovery,&f.checkpoint,&prefix,next_root};
    const auto guard=[](void* raw,uint64_t position,const ReceivingJournal::Digest& digest)noexcept{
        const auto& v=*static_cast<Selection*>(raw);return position==v.root.journal_cut&&digest==v.root.digest&&v.coordinator->validates_assessment_checkpoint(*v.checkpoint,*v.prefix,v.root);
    };
    assert(f.journal.compact(next_root.journal_cut,next_root.digest,guard,&selection)==ReceivingJournal::Status::kOk);
    auto fresh_cut=recovery.selected_cut(f.checkpoint,f.journal);auto fresh_assessment=recovery.assessment_cut(f.checkpoint,prefix,f.journal);assert(fresh_cut&&fresh_assessment);
    AssessmentCompletionLog continued_log(f.journal,*fresh_cut,completion_limits(),result_scratch,prefix,fresh_assessment->prefix());
    AssessmentPublication continued_publication(config().context,*fresh_cut,*fresh_assessment,config().analytical,reloaded.windows,reloaded.registers);
    DurableReceivingParticipant durable(durable_config(),reloaded.work,reloaded.owners,reloaded.historical,f.journal,f.replay,f.keys,fresh_cut);
    assert(durable.status()==AdmissionParticipant::Status::kOk);
    ReceivingStore receiving(f.replay,f.archive,reloaded.retained,f.keys,durable);ReceivingStore::Receipt receipt{};
    const auto fresh=make_signed_exec(2,f.keys);
    assert(receiving.receive_exec(fresh,5'000'600,receipt)==ReceivingStore::Outcome::kAccepted);
    const auto* control=recovery.next_unfinished_assessment();assert(control&&control->producer_sequence==2);
    assert(recovery.assess_and_complete(f.journal,continued_log,continued_publication,*control,nullptr,b0,cf,independence,5'000'700,result)==Coordinator::Status::Ok);
    assert(result.identity.payload==receipt.payload_digest&&continued_log.stored_count()==2&&recovery.restored_assessment_count()==2);
    assert(recovery.release_completed_assessment_owner(f.journal,*control,5'000'750)==Coordinator::Status::Ok);
    assert(reloaded.work.outstanding_assessments()==0&&!recovery.next_unfinished_assessment());
}

void late_analytical_refusal_preserves_deferred_pin_plan(bool orphaned_window){
    CompletionFixture f(1024);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    const auto first=f.admit(1,0);AssessmentRecord::Value declared_second;
    ReceivingStore::Receipt second_admission{};
    if(orphaned_window){
        const auto frame=make_signed_observation(TestModality::kFile,2,f.keys);
        assert(f.receiving->receive_observation(frame,5'000'200,second_admission)==ReceivingStore::Outcome::kAccepted);
    }else declared_second=f.admit(2,0);
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'250,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;
    const auto* first_work=coordinator.next_unfinished_assessment();assert(first_work&&first_work->producer_sequence==1);
    std::unique_ptr<Coordinator::AssessmentInput> original;
    assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*first_work,scratch,completion_limits(),result_scratch,original)==Coordinator::Status::Ok);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*first_work,original.get(),b0,cf,independence,5'000'300,result)==Coordinator::Status::Ok);
    AssessmentCompletionLog::Receipt second_receipt{};
    if(orphaned_window){
        const auto* second_work=coordinator.next_unfinished_assessment();assert(second_work&&second_work->producer_sequence==2);
        assert(coordinator.restore_assessment_input(f.checkpoint,f.journal,*second_work,scratch,completion_limits(),result_scratch,original)==Coordinator::Status::Ok);
        assert(coordinator.assess_and_complete(f.journal,log,publication,*second_work,original.get(),b0,cf,independence,5'000'320,result)==Coordinator::Status::Ok);
        declared_second=result;
        const auto receipt=[](void* raw,const AssessmentRecord::Value& value,const AssessmentCompletionLog::Receipt& stored){
            if(value.identity.sequence==2)*static_cast<AssessmentCompletionLog::Receipt*>(raw)=stored;
            return true;
        };
        assert(log.visit_stored(receipt,&second_receipt)==AssessmentCompletionLog::Status::Ok&&second_receipt.sequence==2);
    }else{
        // Valid storage encoding with an intentionally future completion time;
        // this is a refusal oracle, not a claim of canonical B0 computation.
        assert(log.store(declared_second,6'000'000,second_receipt)==AssessmentCompletionLog::Status::Ok);
    }
    auto release=stage_unapplied_work_release(coordinator,f.journal,f.archive,*first_work);
    if(orphaned_window){
        // Deliberately bypass the live release guard in this negative fixture.
        // A completed result alone cannot discard an unresolved window owner.
        const auto& id=declared_second.identity;EvidenceArchive::RecordView record{};
        assert(f.archive.inspect(id.archive,record)==EvidenceArchive::Status::kOk&&record.pins==1);
        release.transaction=f.journal.next_sequence();release.evidence=id.archive;release.revision=id.revision;
        release.signer=id.signer;release.producer_epoch=id.epoch;release.producer_sequence=id.sequence;release.payload_digest=id.payload;
        release.observed_boottime_ns=record.observed_boottime_ns;release.facts.prepared_boottime_ns=id.evaluation_boottime_ns;
        release.owner_id=DurableReceivingParticipant::assessment_id(config().context,id.signer,id.epoch,id.sequence,id.payload);
        release.pin_transition.expected_pins=1;release.pin_transition.resulting_pins=0;
        release.pin_transition.cause_sequence=second_receipt.commit_journal_sequence;release.pin_transition.cause_digest=second_receipt.record_digest;
        release.pin_transition.transition_boottime_ns=5'000'450;release.pin_transition.previous_sequence=0;
        for(auto seq=f.journal.first_sequence();seq<f.journal.next_sequence();++seq){
            ReceivingJournal::Entry row{};assert(f.journal.read(seq,row)==ReceivingJournal::Status::kOk);
            if(row.kind==ReceivingJournal::Kind::kOwnerAcquire&&row.evidence.absolute_offset==id.archive.absolute_offset&&row.evidence.generation==id.archive.generation)
                release.pin_transition.previous_sequence=seq;
        }
        assert(release.pin_transition.previous_sequence);
        ReceivingJournal::Reservation reservation{};assert(f.journal.reserve(1,reservation)==ReceivingJournal::Status::kOk);
        uint64_t ignored{};assert(f.journal.append(reservation,release,ignored)==ReceivingJournal::Status::kOk);
    }
    const auto bytes=[](const std::string& path){std::ifstream input(path,std::ios::binary);assert(input);return std::vector<uint8_t>{std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>()};};
    const auto archive_before=bytes(f.dir.file("archive")),journal_before=bytes(f.dir.file("journal"));
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    State reloaded(f.archive);Coordinator recovery(config(),reloaded.parts(),f.archive,f.replay);
    const auto status=recovery.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'500,scratch,completion_limits(),result_scratch);
    std::cerr<<"late_analytical_refusal="<<static_cast<unsigned>(status)<<" orphaned_window="<<orphaned_window<<"\n";
    assert(status==(orphaned_window?Coordinator::Status::Inconsistent:Coordinator::Status::BindingMismatch));
    assert(recovery.state()!=RecoveryState::Ready&&reloaded.work.outstanding_assessments()==0);
    assert(bytes(f.dir.file("archive"))==archive_before&&bytes(f.dir.file("journal"))==journal_before);
    EvidenceArchive::RecordView record{};assert(f.archive.inspect(first.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==2);
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
}

void failed_recovery_cut_preserves_committed_release_pins(){
    CompletionFixture f(512);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    const auto admitted=f.admit(1,0);
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;AssessmentRecord::Value result;
    const auto* work=coordinator.next_unfinished_assessment();assert(work);
    assert(coordinator.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::Ok);
    struct Release {Coordinator* coordinator;ReceivingJournal* journal;const ObservationAssessmentWork* work;bool called{};Coordinator::Status status{Coordinator::Status::Invalid};} release{&coordinator,&f.journal,work};
    const auto hold_inspection=[](void* raw,const EvidenceArchive::RecordView&){
        auto& r=*static_cast<Release*>(raw);
        if(!r.called){r.called=true;r.status=r.coordinator->release_completed_assessment_owner(*r.journal,*r.work,5'000'350);}
        return true;
    };
    assert(f.archive.visit_committed(hold_inspection,&release)==EvidenceArchive::Status::kOk);
    assert(release.called&&release.status==Coordinator::Status::Unknown&&coordinator.state()==RecoveryState::Unknown);
    assert(restored.work.outstanding_assessments()==1&&restored.owners.live_owners()==1);
    EvidenceArchive::RecordView record{};
    assert(f.archive.inspect(admitted.identity.archive,record)==EvidenceArchive::Status::kOk&&record.pins==2);
    ReceivingJournal::Entry pending{};bool found=false;
    for(auto seq=f.journal.first_sequence();seq<f.journal.next_sequence();++seq){
        ReceivingJournal::Entry row{};assert(f.journal.read(seq,row)==ReceivingJournal::Status::kOk);
        if(row.kind==ReceivingJournal::Kind::kAdmissionPending){pending=row;found=true;break;}
    }
    assert(found);pending.transaction=f.journal.next_sequence();pending.producer_sequence=2;
    ReceivingJournal::Reservation reservation{};assert(f.journal.reserve(1,reservation)==ReceivingJournal::Status::kOk);
    uint64_t ignored{};assert(f.journal.append(reservation,pending,ignored)==ReceivingJournal::Status::kOk);
    const auto file_bytes=[](const std::string& path){std::ifstream input(path,std::ios::binary);assert(input);return std::vector<uint8_t>{std::istreambuf_iterator<char>(input),std::istreambuf_iterator<char>()};};
    const auto archive_before=file_bytes(f.dir.file("archive")),journal_before=file_bytes(f.dir.file("journal"));
    LocalV2Replay::Snapshot before{},after{};assert(f.replay.inspect(before)==LocalV2Replay::InspectionStatus::Ok);
    State reloaded(f.archive);Coordinator recovery(config(),reloaded.parts(),f.archive,f.replay);
    const auto status=recovery.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'500,scratch,completion_limits(),result_scratch);
    assert(status==Coordinator::Status::Unknown&&recovery.state()!=RecoveryState::Ready);
    assert(f.archive.inspect(admitted.identity.archive,record)==EvidenceArchive::Status::kOk);
    std::cerr<<"failed_cut_status="<<static_cast<unsigned>(status)<<" archive_pins="<<record.pins<<"\n";
    assert(record.pins==2&&file_bytes(f.dir.file("archive"))==archive_before);
    assert(file_bytes(f.dir.file("journal"))==journal_before&&reloaded.work.outstanding_assessments()==0);
    assert(f.replay.inspect(after)==LocalV2Replay::InspectionStatus::Ok&&before==after);
}

void owner_release_transaction_and_idempotent_recovery(){
    CompletionFixture f(512);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    (void)f.admit(1,0);
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;
    const auto* work=coordinator.next_unfinished_assessment();assert(work&&work->producer_sequence==1);
    AssessmentRecord::Value result;
    assert(coordinator.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::Ok);
    assert(restored.work.outstanding_assessments()==1&&restored.owners.live_owners()==1);
    EvidenceArchive::RecordView record{};
    EvidenceArchive::ArchiveRef ref{work->evidence.append_log_offset,work->evidence.archive_generation,work->evidence.length,work->evidence.digest};
    assert(f.archive.inspect(ref,record)==EvidenceArchive::Status::kOk&&record.pins==2);

    assert(coordinator.release_completed_assessment_owner(f.journal,*work,5'000'350)==Coordinator::Status::Ok);
    assert(f.archive.inspect(ref,record)==EvidenceArchive::Status::kOk&&record.pins==1);
    assert(restored.owners.live_owners()==0);
    assert(restored.work.outstanding_assessments()==0);
    assert(!coordinator.next_unfinished_assessment());

    State reloaded(f.archive);Coordinator recovered(config(),reloaded.parts(),f.archive,f.replay);
    assert(recovered.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'400,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    assert(recovered.restored_assessment_count()==1);
    assert(reloaded.work.outstanding_assessments()==0);
    assert(reloaded.owners.live_owners()==0);
    assert(f.archive.inspect(ref,record)==EvidenceArchive::Status::kOk&&record.pins==1);
    assert(!recovered.next_unfinished_assessment());
}

void recovery_handles_history_greater_than_fifo_slots(){
    auto owner_bounds=owners_config();owner_bounds.owner_capacity=64;
    owner_bounds.revision_claim_capacity=64;owner_bounds.detached_claim_capacity=64;
    auto retained_bounds=retained_config();retained_bounds.revision_capacity=64;
    CompletionFixture f(1024,owner_bounds,retained_bounds);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    Coordinator coordinator(config(),f.state.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'000,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,f.state.windows,f.state.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;

    for(uint64_t seq=1;seq<=40;++seq){
        const auto t_admit=5'000'000+seq*100'000;
        (void)f.admit(seq,publication.last_published_sequence(),t_admit);
        const auto* work=coordinator.next_unfinished_assessment();assert(work&&work->producer_sequence==seq);
        AssessmentRecord::Value result;
        assert(coordinator.assess_and_complete(f.journal,log,publication,*work,nullptr,b0,cf,independence,t_admit+20,result)==Coordinator::Status::Ok);
        assert(coordinator.release_completed_assessment_owner(f.journal,*work,t_admit+30)==Coordinator::Status::Ok);
    }
    assert(f.state.work.outstanding_assessments()==0);
    assert(f.state.owners.live_owners()==0);
    assert(!coordinator.next_unfinished_assessment());

    State reloaded(f.archive,owner_bounds,retained_bounds);Coordinator recovered(config(),reloaded.parts(),f.archive,f.replay);
    assert(recovered.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,9'500'000,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    assert(recovered.restored_assessment_count()==40);
    assert(reloaded.work.outstanding_assessments()==0);
    assert(reloaded.owners.live_owners()==0);
    assert(!recovered.next_unfinished_assessment());
}

void owner_release_negative_controls(){
    CompletionFixture f(512);std::vector<uint8_t> scratch(65536),result_scratch(65536);
    (void)f.admit(1,0);
    State restored(f.archive);Coordinator coordinator(config(),restored.parts(),f.archive,f.replay);
    assert(coordinator.restore_with_assessment_tail(f.checkpoint,f.selected->checkpoint(),f.journal,5'000'200,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    const auto* first_work=coordinator.next_unfinished_assessment();assert(first_work&&first_work->producer_sequence==1);

    assert(coordinator.release_completed_assessment_owner(f.journal,*first_work,5'000'300)==Coordinator::Status::Invalid);
    assert(coordinator.release_completed_assessment_owner(f.journal,*first_work,0)==Coordinator::Status::Invalid);
    assert(coordinator.release_completed_assessment_owner(f.journal,*first_work,first_work->prepared_boottime_ns-1)==Coordinator::Status::Invalid);

    auto selected=coordinator.selected_cut(f.checkpoint,f.journal);auto cut=coordinator.assessment_cut(f.checkpoint,f.checkpoint,f.journal);assert(selected&&cut);
    AssessmentCompletionLog log(f.journal,*selected,completion_limits(),result_scratch);
    AssessmentPublication publication(config().context,*selected,*cut,config().analytical,restored.windows,restored.registers);
    BaselineB0Evaluator b0;CounterfactualEvaluator cf;CandidateIndependenceModel independence;
    AssessmentRecord::Value result;
    assert(coordinator.assess_and_complete(f.journal,log,publication,*first_work,nullptr,b0,cf,independence,5'000'300,result)==Coordinator::Status::Ok);

    const auto saved_work=*first_work;
    assert(coordinator.release_completed_assessment_owner(f.journal,*first_work,5'000'350)==Coordinator::Status::Ok);
    assert(coordinator.release_completed_assessment_owner(f.journal,saved_work,5'000'360)==Coordinator::Status::Invalid);

    CompletionFixture f2(512);
    (void)f2.admit(1,0);
    const auto connect=make_signed_observation(TestModality::kConnect,2,f2.keys);
    ReceivingStore::Receipt connect_receipt{};
    assert(f2.receiving->receive_observation(connect,5'000'200,connect_receipt)==ReceivingStore::Outcome::kAccepted);

    State restored2(f2.archive);Coordinator coordinator2(config(),restored2.parts(),f2.archive,f2.replay);
    assert(coordinator2.restore_with_assessment_tail(f2.checkpoint,f2.selected->checkpoint(),f2.journal,5'000'300,scratch,completion_limits(),result_scratch)==Coordinator::Status::Ok);
    auto selected2=coordinator2.selected_cut(f2.checkpoint,f2.journal);auto cut2=coordinator2.assessment_cut(f2.checkpoint,f2.checkpoint,f2.journal);assert(selected2&&cut2);
    AssessmentCompletionLog log2(f2.journal,*selected2,completion_limits(),result_scratch);
    AssessmentPublication publication2(config().context,*selected2,*cut2,config().analytical,restored2.windows,restored2.registers);

    const auto* exec_work=coordinator2.next_unfinished_assessment();assert(exec_work&&exec_work->producer_sequence==1);
    std::unique_ptr<Coordinator::AssessmentInput> original;
    assert(coordinator2.restore_assessment_input(f2.checkpoint,f2.journal,*exec_work,scratch,completion_limits(),result_scratch,original)==Coordinator::Status::Ok);
    AssessmentRecord::Value exec_result;
    assert(coordinator2.assess_and_complete(f2.journal,log2,publication2,*exec_work,original.get(),b0,cf,independence,5'000'400,exec_result)==Coordinator::Status::Ok);
    assert(coordinator2.release_completed_assessment_owner(f2.journal,*exec_work,5'000'410)==Coordinator::Status::Ok);

    const auto* connect_work=coordinator2.next_unfinished_assessment();assert(connect_work&&connect_work->producer_sequence==2);
    std::unique_ptr<Coordinator::AssessmentInput> connect_original;
    assert(coordinator2.restore_assessment_input(f2.checkpoint,f2.journal,*connect_work,scratch,completion_limits(),result_scratch,connect_original)==Coordinator::Status::Ok);
    AssessmentRecord::Value connect_result;
    assert(coordinator2.assess_and_complete(f2.journal,log2,publication2,*connect_work,connect_original.get(),b0,cf,independence,5'000'450,connect_result)==Coordinator::Status::Ok);
    assert(coordinator2.release_completed_assessment_owner(f2.journal,*connect_work,5'000'500)==Coordinator::Status::Invalid);
}

}
int main(int argc,char** argv){if(argc==2&&std::string(argv[1])=="--deferred-pin-late-refusal"){late_analytical_refusal_preserves_deferred_pin_plan(false);late_analytical_refusal_preserves_deferred_pin_plan(true);return 0;}if(argc==2&&std::string(argv[1])=="--deferred-pin-valid"){deferred_pin_commit_applies_once_and_allows_fresh_control(false);deferred_pin_commit_applies_once_and_allows_fresh_control(true);return 0;}if(argc==2&&std::string(argv[1])=="--failed-cut-pin-review"){failed_recovery_cut_preserves_committed_release_pins();return 0;}if(argc==2&&std::string(argv[1])=="--exit-release-protected"){completed_exit_release_keeps_protected_context(false);completed_exit_release_keeps_protected_context(true);return 0;}if(argc==2&&std::string(argv[1])=="--exit-release-live"){completed_exit_release_preserves_exact_history(true);return 0;}if(argc==2&&std::string(argv[1])=="--exit-release-recovery"){completed_exit_release_preserves_exact_history(false);return 0;}if(argc==2&&std::string(argv[1])=="--owner-proof-review"){unproved_owner_release_never_consumes_work_or_pins();malformed_owner_release_proofs_preserve_archive();return 0;}if(argc==2&&std::string(argv[1])=="--receiver-completion"){coordinated_completion_routes_once_and_uses_original_graph();completion_rejects_foreign_log_and_supports_current_input();completion_write_failure_is_fail_stop_and_preserves_ownership();completion_capacity_failure_never_consumes_or_publishes_work();completed_receiver_transaction_survives_exit_and_sigkill();completion_drains_full_window_without_rewriting_original_input();completion_preserves_lifecycle_and_all_modality_results();return 0;}if(argc==2&&std::string(argv[1])=="--completion-input-recovery"){queued_completed_results_restore_before_unfinished_work();unfinished_input_excludes_later_completed_results();full_pending_window_preserves_each_original_input();mixed_unfinished_inputs_keep_exact_modality_boundaries();return 0;}if(argc==2&&std::string(argv[1])=="--completion-input-batch"){queued_completion_preserves_original_input();return 0;}if(argc==2&&std::string(argv[1])=="--completion-input-fifo"){queued_completion_refuses_reordering();return 0;}if(argc==2&&std::string(argv[1])=="--completion-checkpoint"){completion_checkpoint_binds_prefix_and_publication_across_rotation();combined_completion_checkpoint_survives_writer_exit_and_sigkill();return 0;}assert(argc==1);late_analytical_refusal_preserves_deferred_pin_plan(false);late_analytical_refusal_preserves_deferred_pin_plan(true);deferred_pin_commit_applies_once_and_allows_fresh_control(false);deferred_pin_commit_applies_once_and_allows_fresh_control(true);failed_recovery_cut_preserves_committed_release_pins();completed_exit_release_keeps_protected_context(false);completed_exit_release_keeps_protected_context(true);completed_exit_release_preserves_exact_history(true);completed_exit_release_preserves_exact_history(false);unproved_owner_release_never_consumes_work_or_pins();malformed_owner_release_proofs_preserve_archive();owner_release_negative_controls();owner_release_transaction_and_idempotent_recovery();recovery_handles_history_greater_than_fifo_slots();receiver_result_recovery_refuses_future_or_incomplete_completion();receiver_restores_committed_results_before_exposing_unfinished_work();completion_prefix_survives_compaction_without_losing_results();historical_graph_view_never_substitutes_future_exec_or_modality();stored_publication_keeps_original_context_without_clearing_current_unknown();publication_replay_is_ordered_and_preserves_concurrent_conflicts();publication_requires_result_commit_and_restores_one_causal_claim();canceled_or_unstored_publication_preserves_analytical_context();result_transactions_survive_process_exit_and_reject_corrupt_chains();failed_result_write_does_not_finish_or_consume_replay();stored_result_transaction_recovers_without_finishing_work();result_storage_refusal_and_partial_tail_stay_closed();admission_tail_faults_never_publish_or_change_pins();admission_tail_survives_process_exit_and_sigkill();cancelled_preparation_and_changed_key_refusal();journaled_admission_and_prior_proof();journal_capacity_refuses_before_replay_and_allows_retry();failed_commit_preserves_unknown_work_owner();process_reopen_and_malformed_sections();fresh_cut_requires_real_journal_selection();std::cout<<"combined receiver checkpoint: PASS\n";}
