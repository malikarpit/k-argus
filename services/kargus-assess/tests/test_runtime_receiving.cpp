#include "kargus/assess/runtime_receiving.hpp"
#include <atomic>
#include <new>

#include "blake3.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>

using namespace kargus::assess;

namespace {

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
    std::uint32_t child_pid = 4343) {
  std::vector<std::uint8_t> anchor;
  encode_string(1, kBoot, anchor);
  encode_string(2, kCgroup, anchor);
  encode_integer(3, birth_time_ns, anchor);
  encode_integer(4, 4242, anchor);
  encode_integer(5, 4026531840ULL, anchor);

  std::vector<std::uint8_t> modality_payload;
  std::uint32_t modality_field = 5;
  if (modality == TestModality::kExec) {
    encode_bytes(1, anchor, modality_payload);
    encode_string(2, "/usr/bin/fixture", modality_payload);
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
  const auto event_time = 1'100'000 + sequence * 100'000;
  encode_integer(1, event_time, temporal);
  encode_integer(2, event_time + 100'000, temporal);
  encode_integer(3, event_time + 200'000, temporal);
  encode_integer(4, event_time + 300'000, temporal);
  encode_integer(5, 10'000'000, temporal);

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
  encode_integer(2, 7, local_v2);
  encode_integer(3, sequence, local_v2);
  encode_integer(4, 1, local_v2);
  encode_integer(5, (modality == TestModality::kFork || modality == TestModality::kExit) ? 2 : 1,
                 local_v2);

  std::array<std::uint8_t, 32> seed{};
  seed[0] = 9;  // Deterministic test-only Ed25519 seed.
  using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
  Pkey private_key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                 seed.data(), seed.size()), EVP_PKEY_free);
  assert(private_key);
  std::array<std::uint8_t, 32> public_key{};
  std::size_t public_length = public_key.size();
  assert(EVP_PKEY_get_raw_public_key(private_key.get(), public_key.data(), &public_length) == 1);
  assert(public_length == public_key.size());
  const auto signer_key_id = key_id(public_key);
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

}  // namespace fixture helpers

namespace {
std::atomic<bool> count_new{false};
std::atomic<std::size_t> new_calls{0};
}
[[gnu::noinline]] void* operator new(std::size_t size) {
  if (count_new.load()) ++new_calls;
  if (auto* p = std::malloc(size == 0 ? 1 : size)) return p;
  throw std::bad_alloc();
}
[[gnu::noinline]] void* operator new[](std::size_t size) { return ::operator new(size); }
[[gnu::noinline]] void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
  try { return ::operator new(size); } catch (const std::bad_alloc&) { return nullptr; }
}
[[gnu::noinline]] void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
  try { return ::operator new[](size); } catch (const std::bad_alloc&) { return nullptr; }
}
// Keep replacement deallocators out of line so GCC diagnoses callers using
// this actual paired test allocator rather than inlining free into operator-new
// call sites. AddressSanitizer allocation-family checks remain enabled.
[[gnu::noinline]] void operator delete(void* p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete[](void* p) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete(void* p, std::size_t) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
[[gnu::noinline]] void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }

void test_work_is_reserved_before_admission_and_completed_separately() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys keys;
  const auto frame = make_signed_exec(1, keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive"), 1 << 20, 128, 65536});
  RetainedState retained(retained_config());
  CausalDagEngine graph;
  RuntimeReceivingParticipant participant(graph, archive, retained);
  ReceivingStore store(replay, archive, retained, keys, participant);
  ReceivingStore::Receipt receipt;
  assert(store.receive_exec(frame, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(participant.outstanding_assessments() == 1);
  const auto* work = participant.next_assessment();
  assert(work && work->producer_epoch == 7 && work->producer_sequence == 1);
  assert(std::get<ParsedProcessExec>(work->observation).event_id == "event-1");
  assert(work->evidence.archive_generation == receipt.evidence.generation);
  assert(receipt.evidence.digest == hash_bytes(frame));
  assert(work->revision.generation == receipt.revision.generation);
  assert(graph.node_count() == 1 && !graph.get_node("event-1"));
  assert(!participant.finish_assessment(false));
  assert(participant.outstanding_assessments() == 1);
  assert(store.receive_exec(frame, 5'000'002, receipt) == ReceivingStore::Outcome::kDuplicate);
  assert(participant.outstanding_assessments() == 1);
  assert(participant.finish_assessment(true));
  assert(participant.outstanding_assessments() == 0 && participant.owned_work_bytes() == 0);
}

void test_full_work_queue_refuses_before_replay_and_recovers_with_same_frame() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive"), 1 << 20, 128, 65536});
  RetainedState retained(retained_config());
  CausalDagEngine graph;
  RuntimeReceivingParticipant participant(graph, archive, retained);
  ReceivingStore store(replay, archive, retained, keys, participant);
  ReceivingStore::Receipt receipt;
  for (std::size_t seq = 1; seq <= RuntimeReceivingParticipant::kWorkSlots; ++seq) {
    const auto frame = make_signed_observation(TestModality::kFile, seq, keys);
    assert(store.receive_observation(frame, 5'000'000 + seq, receipt) ==
           ReceivingStore::Outcome::kAccepted);
  }
  assert(participant.outstanding_assessments() == 32);
  assert(participant.owned_work_bytes() <= RuntimeReceivingParticipant::kWorkByteCeiling);
  const auto refused = make_signed_observation(TestModality::kFile, 33, keys);
  const auto records_before = archive.live_records();
  assert(store.receive_observation(refused, 5'000'034, receipt) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(replay.pending_count() == 0 && archive.live_records() == records_before);
  assert(participant.finish_assessment(true));
  assert(store.receive_observation(refused, 5'000'035, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(participant.next_assessment()->producer_sequence == 2);
  while (participant.next_assessment()) assert(participant.finish_assessment(true));
  assert(participant.owned_work_bytes() == 0);
}

void test_prepare_cancel_and_commit_have_distinct_publication_boundaries() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys keys;
  const auto frame = make_signed_exec(1, keys);
  const auto verified = ProtoDecoder::parse_and_verify_evidence_object(frame.data(), frame.size(), keys);
  assert(verified);
  EvidenceArchive archive({dir.file("archive"), 1 << 20, 128, 65536});
  EvidenceArchive::Reservation reservation;
  assert(archive.prepare(frame, 1'300'000, reservation) == EvidenceArchive::Status::kOk);
  EvidenceArchive::ArchiveRef preview;
  assert(archive.describe_pending(reservation, preview) == EvidenceArchive::Status::kOk);
  RetainedState::EvidenceRef reference{};
  reference.append_log_offset = preview.absolute_offset;
  reference.archive_generation = preview.generation;
  reference.length = preview.length;
  reference.digest = preview.digest;
  reference.producer_epoch = 7; reference.sequence = 1;
  RetainedState retained(retained_config());
  CausalDagEngine graph;
  RuntimeReceivingParticipant participant(graph, archive, retained);
  AdmissionParticipant::Reservation work;
  assert(participant.prepare_observation(*verified, reference, 5'000'000, work) ==
         AdmissionParticipant::Status::kOk);
  assert(graph.node_count() == 0 && !participant.next_assessment());
  participant.cancel_exec(work);
  assert(graph.node_count() == 0 && !participant.next_assessment());
  assert(participant.prepare_observation(*verified, reference, 5'000'001, work) ==
         AdmissionParticipant::Status::kOk);
  EvidenceArchive::ArchiveRef committed;
  assert(archive.commit(reservation, committed) == EvidenceArchive::Status::kOk);
  new_calls = 0; count_new = true;
  const auto status = participant.commit_observation(*verified, work, {});
  count_new = false;
  assert(status == AdmissionParticipant::Status::kOk && new_calls.load() == 0);
  assert(graph.node_count() == 1 && participant.outstanding_assessments() == 0);
  assert(!participant.next_assessment());
  new_calls = 0; count_new = true;
  const auto finalized = participant.finalize_observation(work);
  count_new = false;
  assert(finalized && new_calls.load() == 0);
  assert(graph.node_count() == 1 && participant.outstanding_assessments() == 1);
  assert(participant.finish_assessment(true));
}

void test_failed_work_pin_consumes_reservation_without_publishing_assessment() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys keys;
  const auto frame = make_signed_exec(1, keys);
  const auto verified = ProtoDecoder::parse_and_verify_evidence_object(frame.data(), frame.size(), keys);
  assert(verified);
  EvidenceArchive archive({dir.file("archive"), 1 << 20, 128, 65536});
  EvidenceArchive::Reservation archive_reservation;
  assert(archive.prepare(frame, 1'300'000, archive_reservation) == EvidenceArchive::Status::kOk);
  EvidenceArchive::ArchiveRef preview;
  assert(archive.describe_pending(archive_reservation, preview) == EvidenceArchive::Status::kOk);
  RetainedState::EvidenceRef reference{};
  reference.append_log_offset = preview.absolute_offset;
  reference.archive_generation = preview.generation;
  reference.length = preview.length;
  reference.digest = preview.digest;
  reference.producer_epoch = 7; reference.sequence = 1;
  RetainedState retained(retained_config());
  CausalDagEngine graph;
  RuntimeReceivingParticipant participant(graph, archive, retained);
  AdmissionParticipant::Reservation work;
  assert(participant.prepare_observation(*verified, reference, 5'000'000, work) ==
         AdmissionParticipant::Status::kOk);
  // A not-yet-committed archive record cannot be pinned as downstream proof.
  assert(participant.commit_observation(*verified, work, {}) == AdmissionParticipant::Status::kUnknown);
  assert(graph.node_count() == 0 && participant.outstanding_assessments() == 0 &&
         participant.context_incomplete());
  assert(participant.prepare_observation(*verified, reference, 5'000'001, work) ==
         AdmissionParticipant::Status::kOk);
  EvidenceArchive::ArchiveRef committed;
  assert(archive.commit(archive_reservation, committed) == EvidenceArchive::Status::kOk);
  assert(participant.commit_observation(*verified, work, {}) == AdmissionParticipant::Status::kOk);
  assert(!participant.next_assessment());
  participant.mark_unknown();
  participant.cancel_exec(work);
  assert(!participant.finalize_observation(work) && !participant.next_assessment());
}

void test_full_graph_refuses_new_resource_before_replay_but_existing_control_passes() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive"), 1 << 20, 128, 65536});
  RetainedState retained(retained_config());
  CausalDagEngine graph;
  RuntimeReceivingParticipant participant(graph, archive, retained);
  ReceivingStore store(replay, archive, retained, keys, participant);
  ReceivingStore::Receipt receipt;
  const auto initial = make_signed_exec(1, keys);
  assert(store.receive_exec(initial, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(participant.finish_assessment(true));
  for (std::size_t i = 1; i < CausalDagEngine::MAX_NODE_CAPACITY; ++i) {
    DagNode filler;
    filler.id = "capacity-filler-" + std::to_string(i);
    assert(graph.add_node(filler));
  }
  const auto refused = make_signed_observation(TestModality::kFile, 2, keys);
  assert(store.receive_observation(refused, 5'000'002, receipt) == ReceivingStore::Outcome::kResourceLimit);
  assert(replay.pending_count() == 0 && archive.live_records() == 1 &&
         retained.live_revisions() == 1 && participant.outstanding_assessments() == 0);
  const auto fresh = make_signed_exec(2, keys);
  assert(store.receive_exec(fresh, 5'000'003, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(graph.node_count() == CausalDagEngine::MAX_NODE_CAPACITY);
  assert(participant.finish_assessment(true));
}

void test_allocation_profile_is_versioned_and_rejects_threshold_overrides() {
  const std::string valid = R"({"version":1,"lifetime_capacity":60001,"revision_capacity":60001,"resource_capacity":8,"archive_bytes":1048576,"archive_records":120000})";
  const auto profile = parse_observation_state_profile(valid);
  assert(profile && profile->lifetime_capacity == 60001 && profile->revision_capacity == 60001 &&
         profile->resource_capacity == 8 && profile->archive_bytes == 1048576 &&
         profile->archive_records == 120000);
  for (const auto& invalid : {std::string{}, std::string("{}"), valid + "null",
       std::string("[1]"), valid.substr(0, valid.size() - 1) + ",\"retention_ns\":1}",
       valid.substr(0, valid.size() - 1) + ",\"version\":1}",
       std::string(4097, ' ')})
    assert(!parse_observation_state_profile(invalid));
  for (const std::string replacement : {"0", "2", "01", "-1", "1.0", "18446744073709551616"}) {
    auto changed = valid;
    changed.replace(changed.find("1,"), 1, replacement);
    assert(!parse_observation_state_profile(changed));
  }
}

void test_finalized_exit_retires_only_working_projection_and_keeps_exact_history() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive"), 1 << 20, 128, 65536});
  RetainedState retained(retained_config());
  CausalDagEngine graph;
  RuntimeReceivingParticipant participant(graph, archive, retained);
  ReceivingStore store(replay, archive, retained, keys, participant);
  ReceivingStore::Receipt receipt;
  const auto initial = make_signed_exec(1, keys);
  assert(store.receive_exec(initial, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  const auto exact_revision = receipt.revision;
  const auto exact_evidence = receipt.evidence;
  assert(participant.finish_assessment(true));
  const auto opened = make_signed_observation(TestModality::kFile, 2, keys);
  assert(store.receive_observation(opened, 5'000'002, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(participant.finish_assessment(true));
  assert(graph.node_count() == 2);
  const auto exit = make_signed_observation(TestModality::kExit, 3, keys);
  assert(store.receive_observation(exit, 5'000'003, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(graph.node_count() == 2 && retained.live_lifetimes() == 1 && retained.live_revisions() == 1);
  assert(!participant.finish_assessment(false) && graph.node_count() == 2);
  new_calls = 0; count_new = true;
  const bool finished = participant.finish_assessment(true);
  count_new = false;
  assert(finished && new_calls.load() == 0 && graph.node_count() == 0);
  assert(retained.live_lifetimes() == 1 && retained.live_revisions() == 1);
  RetainedState::RevisionView history;
  assert(retained.resolve(exact_revision, history) == RetainedState::Status::kOk);
  assert(history.evidence.archive_generation == exact_evidence.generation);
  std::vector<std::uint8_t> bytes(initial.size());
  std::size_t read{};
  assert(archive.read_into(exact_evidence, bytes, read) == EvidenceArchive::Status::kOk &&
         read == initial.size() && bytes == initial);
  assert(store.receive_observation(exit, 5'000'004, receipt) == ReceivingStore::Outcome::kDuplicate);
  assert(!participant.next_assessment());
}

int main() {
  test_work_is_reserved_before_admission_and_completed_separately();
  test_full_work_queue_refuses_before_replay_and_recovers_with_same_frame();
  test_prepare_cancel_and_commit_have_distinct_publication_boundaries();
  test_failed_work_pin_consumes_reservation_without_publishing_assessment();
  test_full_graph_refuses_new_resource_before_replay_but_existing_control_passes();
  test_allocation_profile_is_versioned_and_rejects_threshold_overrides();
  test_finalized_exit_retires_only_working_projection_and_keeps_exact_history();
}
