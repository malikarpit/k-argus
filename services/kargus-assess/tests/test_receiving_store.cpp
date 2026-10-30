#include "kargus/assess/receiving_store.hpp"

#include "blake3.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <fcntl.h>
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
    std::uint32_t child_pid = 4343,
    std::uint64_t validity_time_ns = 10'000'000,
    std::uint64_t base_time_ns = 1'100'000) {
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
  const auto event_time = base_time_ns + sequence * 100'000;
  encode_integer(1, event_time, temporal);
  encode_integer(2, event_time + 100'000, temporal);
  encode_integer(3, event_time + 200'000, temporal);
  encode_integer(4, event_time + 300'000, temporal);
  encode_integer(5, validity_time_ns, temporal);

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
    std::uint64_t birth_time_ns = 1'000'000,
    std::uint64_t validity_time_ns = 10'000'000) {
  return make_signed_observation(TestModality::kExec, sequence, trusted_keys,
                                 birth_time_ns, 1'050'000, 4343, validity_time_ns);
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

struct Participant final : AdmissionParticipant {
  Status prior_status{Status::kOk};
  mutable unsigned confirmations{};
  mutable bool prior_inputs_valid{true};
  Status confirm_prior_admission(const VerifiedEvidence& evidence,
      const RetainedState::SignerId& signer,const LocalV2Replay::Digest& payload)const noexcept override {
    ++confirmations;
    const auto& parsed=evidence.get();
    prior_inputs_valid=prior_inputs_valid && parsed.producer_epoch!=0 && parsed.producer_sequence!=0 &&
      signer==hash_bytes({reinterpret_cast<const uint8_t*>(parsed.verified_signer_key_id.data()),parsed.verified_signer_key_id.size()}) &&
      payload==hash_bytes(parsed.raw_payload);
    return prior_status;
  }
  bool reject_prepare{};
  bool reject_commit{};
  bool throw_prepare{};
  bool throw_commit{};
  bool corrupt_pending_replay_record{};
  std::string replay_path;
  bool require_incomplete_context_before_prepare{};
  bool require_incomplete_context_before_commit{};
  std::uint64_t next_token{1};
  unsigned prepares{};
  unsigned commits{};
  unsigned finalizations{};
  unsigned cancels{};
  unsigned unknowns{};
  Status prepare_observation(const VerifiedEvidence& evidence,
                            const RetainedState::EvidenceRef& evidence_ref,
                            std::uint64_t trusted_now_boottime_ns,
                            Reservation& out) override {
    ++prepares;
    if (require_incomplete_context_before_prepare) assert(unknowns != 0);
    assert(evidence->exec_payload || evidence->connect_payload || evidence->file_payload ||
           evidence->lifecycle_payload);
    assert(evidence_ref.length != 0 && evidence_ref.archive_generation != 0);
    assert(trusted_now_boottime_ns != 0);
    out.token = next_token++;
    if (reject_prepare) return Status::kResourceLimit;
    if (throw_prepare) throw std::runtime_error("test participant prepare fault");
    return Status::kOk;
  }
  Status commit_observation(const VerifiedEvidence& evidence, Reservation reservation,
                            RetainedState::RevisionRef revision) override {
    ++commits;
    if (require_incomplete_context_before_commit && evidence->producer_sequence == 3)
      assert(unknowns != 0);
    assert(reservation.token != 0);
    if (evidence->exec_payload) assert(revision.generation != 0);
    else assert(revision.generation == 0 && revision.slot == 0);
    if (throw_commit) throw std::runtime_error("test participant commit fault");
    if (corrupt_pending_replay_record) {
      const int fd = ::open(replay_path.c_str(), O_RDWR | O_CLOEXEC);
      assert(fd >= 0);
      // First admission uses signer-domain 0 and journal generation 1, whose
      // slot is generation % recent. Corrupt only the private test fixture's
      // prepared-record checksum after participant commit, before replay commit.
      constexpr auto checksum_offset = LocalV2Replay::header_bytes +
          LocalV2Replay::record_bytes + 95;
      std::uint8_t byte{};
      assert(::pread(fd, &byte, sizeof(byte), checksum_offset) == sizeof(byte));
      byte ^= 0x80;
      assert(::pwrite(fd, &byte, sizeof(byte), checksum_offset) == sizeof(byte));
      ::close(fd);
      corrupt_pending_replay_record = false;
    }
    return reject_commit ? Status::kUnknown : Status::kOk;
  }
  Status prepare_exec(const VerifiedEvidence& evidence,
                      const RetainedState::EvidenceRef& evidence_ref,
                      std::uint64_t trusted_now_boottime_ns,
                      Reservation& out) override {
    ++prepares;
    assert(evidence->exec_payload.has_value());
    assert(evidence_ref.length != 0 && evidence_ref.archive_generation != 0);
    assert(trusted_now_boottime_ns != 0);
    if (reject_prepare) return Status::kResourceLimit;
    out.token = next_token++;
    if (throw_prepare) throw std::runtime_error("test participant prepare fault");
    return Status::kOk;
  }
  Status commit_exec(Reservation reservation,
                     RetainedState::RevisionRef revision) override {
    ++commits;
    assert(reservation.token != 0 && revision.generation != 0);
    if (throw_commit) throw std::runtime_error("test participant commit fault");
    return reject_commit ? Status::kUnknown : Status::kOk;
  }
  void cancel_exec(Reservation reservation) noexcept override {
    assert(reservation.token != 0);
    ++cancels;
  }
  bool finalize_observation(Reservation reservation) noexcept override {
    assert(reservation.token != 0);
    ++finalizations;
    return true;
  }
  void mark_unknown() noexcept override { ++unknowns; }
};

struct LegacyExecParticipant final : AdmissionParticipant {
  std::uint64_t next_token{1};
  unsigned prepares{};
  unsigned commits{};
  Status prepare_exec(const VerifiedEvidence& evidence,
                      const RetainedState::EvidenceRef& evidence_ref,
                      std::uint64_t trusted_now_boottime_ns,
                      Reservation& out) override {
    assert(evidence->exec_payload && evidence_ref.archive_generation != 0 &&
           trusted_now_boottime_ns != 0);
    ++prepares;
    out.token = next_token++;
    return Status::kOk;
  }
  Status commit_exec(Reservation reservation,
                     RetainedState::RevisionRef revision) override {
    assert(reservation.token != 0 && revision.generation != 0);
    ++commits;
    return Status::kOk;
  }
  void cancel_exec(Reservation) noexcept override {}
  void mark_unknown() noexcept override {}
};

void test_reservation_failure_does_not_consume_replay_identity() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto envelope = make_signed_exec(1, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  assert(archive.status() == EvidenceArchive::Status::kOk);
  RetainedState retained(retained_config());
  Participant participant;
  participant.reject_prepare = true;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);

  ReceivingStore::Receipt receipt{};
  assert(store.receive_exec(envelope, 5'000'000, receipt) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(archive.live_records() == 0 && retained.live_lifetimes() == 0 &&
         retained.live_revisions() == 0 && replay.pending_count() == 0);
  assert(participant.cancels == 1);
  auto parsed = ProtoDecoder::parse_and_verify_evidence_object(
      envelope.data(), envelope.size(), trusted_keys);
  assert(parsed.has_value());
  auto signer = parsed->get().verified_signer_key_id;
  std::array<std::uint8_t, 32> signer_digest{};
  blake3_hasher signer_hash;
  blake3_hasher_init(&signer_hash);
  blake3_hasher_update(&signer_hash, signer.data(), signer.size());
  blake3_hasher_finalize(&signer_hash, signer_digest.data(), signer_digest.size());
  std::array<std::uint8_t, 32> payload_digest{};
  blake3_hasher payload_hash;
  blake3_hasher_init(&payload_hash);
  blake3_hasher_update(&payload_hash, parsed->get().raw_payload.data(), parsed->get().raw_payload.size());
  blake3_hasher_finalize(&payload_hash, payload_digest.data(), payload_digest.size());
  assert(!replay.lookup(signer_digest, kBoot, 7, 1, payload_digest, 5'000'001).has_value());

  participant.reject_prepare = false;
  assert(store.receive_exec(envelope, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(receipt.revision.generation != 0 && receipt.evidence.generation != 0);
  assert(archive.live_records() == 1 && retained.live_lifetimes() == 1 &&
         retained.live_revisions() == 1 && participant.commits == 1 && replay.pending_count() == 0);
  assert(store.receive_exec(envelope, 5'000'002, receipt) == ReceivingStore::Outcome::kDuplicate);
  assert(participant.prepares == 2 && participant.commits == 1);
}

void test_post_pending_participant_failure_is_unknown() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto envelope = make_signed_exec(1, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  assert(archive.status() == EvidenceArchive::Status::kOk);
  RetainedState retained(retained_config());
  Participant participant;
  participant.reject_commit = true;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  assert(store.receive_exec(envelope, 5'000'000, receipt) == ReceivingStore::Outcome::kUnknown);
  assert(receipt.revision.generation == 0 && receipt.evidence.generation == 0);
  assert(replay.history_uncertain() && participant.unknowns == 1);
  assert(archive.live_records() == 1 && retained.live_lifetimes() == 1 &&
         retained.live_revisions() == 1 && replay.pending_count() == 1);
  assert(store.receive_exec(envelope, 5'000'001, receipt) == ReceivingStore::Outcome::kUnknown);
}

void test_replay_commit_failure_cancels_private_participant_work() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  const auto envelope = make_signed_exec(1, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  const auto replay_path = dir.file("replay.bin");
  assert(replay.open(replay_path, kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  participant.corrupt_pending_replay_record = true;
  participant.replay_path = replay_path;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  assert(store.receive_exec(envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kUnknown);
  assert(participant.commits == 1 && participant.finalizations == 0 &&
         participant.cancels == 1 && participant.unknowns == 1);
  assert(receipt.context_incomplete && replay.history_uncertain() &&
         replay.pending_count() == 1);
  assert(store.receive_exec(envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kUnknown);
  assert(participant.finalizations == 0 && participant.commits == 1);
}

void test_compact_capacity_refusal_does_not_consume_replay_identity() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto first = make_signed_exec(1, trusted_keys);
  auto second = make_signed_exec(2, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  assert(archive.status() == EvidenceArchive::Status::kOk);
  auto cfg = retained_config();
  cfg.revision_capacity = 1;
  RetainedState retained(cfg);
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  assert(store.receive_exec(first, 5'000'000, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(archive.live_records() == 1 && retained.live_lifetimes() == 1 &&
         retained.live_revisions() == 1 && replay.pending_count() == 0);
  const auto prepares_before_refusal = participant.prepares;
  const auto cancels_before_refusal = participant.cancels;
  assert(store.receive_exec(second, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(archive.live_records() == 1 && retained.live_lifetimes() == 1 &&
         retained.live_revisions() == 1 && replay.pending_count() == 0 &&
         participant.prepares == prepares_before_refusal &&
         participant.cancels == cancels_before_refusal && participant.commits == 1);
}

void test_expiry_and_causality_have_distinct_outcomes_and_binding() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto expired = make_signed_exec(1, trusted_keys);
  auto birth_after_event = make_signed_exec(2, trusted_keys, 2'000'000);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  assert(archive.status() == EvidenceArchive::Status::kOk);
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  const std::array<std::uint8_t, 32> zero_digest{};

  assert(store.receive_exec(birth_after_event, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kInvalidCausality);
  assert(receipt.signer_id != RetainedState::SignerId{} && receipt.producer_sequence == 2);
  assert(store.receive_exec(expired, 10'000'000, receipt) == ReceivingStore::Outcome::kExpired);
  assert(receipt.signer_id != RetainedState::SignerId{} && receipt.producer_epoch == 7 &&
         receipt.producer_sequence == 1 && receipt.payload_digest != zero_digest);
  assert(archive.live_records() == 0 && replay.pending_count() == 0);
  auto forged = expired;
  forged.back() ^= 1;
  assert(store.receive_exec(forged, 10'000'001, receipt) == ReceivingStore::Outcome::kUnauthenticated);
  assert(receipt.signer_id == RetainedState::SignerId{} && receipt.producer_epoch == 0 &&
         receipt.producer_sequence == 0 && receipt.payload_digest == zero_digest);
}

void test_compact_duplicate_does_not_fabricate_assessment_completion() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  const auto envelope = make_signed_exec(1, trusted_keys);
  const auto parsed = ProtoDecoder::parse_and_verify_evidence_object(
      envelope.data(), envelope.size(), trusted_keys);
  assert(parsed && parsed->get().exec_payload);
  const auto& evidence = parsed->get();
  const auto& exec = *evidence.exec_payload;
  std::array<std::uint8_t, 32> signer{};
  blake3_hasher hasher;
  blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, evidence.verified_signer_key_id.data(),
                       evidence.verified_signer_key_id.size());
  blake3_hasher_finalize(&hasher, signer.data(), signer.size());

  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  assert(archive.status() == EvidenceArchive::Status::kOk);
  EvidenceArchive::Reservation archive_reservation{};
  assert(archive.prepare(envelope, exec.observed_time_ns, archive_reservation) ==
         EvidenceArchive::Status::kOk);
  EvidenceArchive::ArchiveRef archive_ref{};
  assert(archive.commit(archive_reservation, archive_ref) == EvidenceArchive::Status::kOk);

  RetainedState retained(retained_config());
  RetainedState::ExecInput input{};
  input.anchor.host_boot_id = boot_bytes();
  input.anchor.cgroup_id[0] = 42;
  input.anchor.birth_boottime_ns = exec.birth_time_ns;
  input.anchor.host_pid = exec.host_pid;
  input.anchor.mount_namespace_id = exec.mnt_ns_id;
  input.resource_key = exec.binary_path;
  input.observed_boottime_ns = exec.observed_time_ns;
  input.signer_id = signer;
  input.evidence.append_log_offset = archive_ref.absolute_offset;
  input.evidence.archive_generation = archive_ref.generation;
  input.evidence.length = archive_ref.length;
  input.evidence.producer_epoch = evidence.producer_epoch;
  input.evidence.sequence = evidence.producer_sequence;
  input.evidence.digest = archive_ref.digest;
  RetainedState::Reservation retained_reservation{};
  assert(retained.prepare_exec(input, 5'000'000, retained_reservation) == RetainedState::Status::kOk);
  RetainedState::RevisionRef stored_revision{};
  assert(retained.commit_exec(retained_reservation, stored_revision) == RetainedState::Status::kOk);

  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  assert(store.receive_exec(envelope, 5'000'001, receipt) == ReceivingStore::Outcome::kIncomplete);
  assert(receipt.revision.generation == 0 && receipt.evidence.generation == 0);
  assert(replay.history_uncertain() && replay.pending_count() == 0 &&
         archive.live_records() == 1 && retained.live_revisions() == 1 &&
         participant.prepares == 0 && participant.commits == 0 &&
         participant.cancels == 0 && participant.unknowns == 1);
}

void test_participant_exceptions_are_contained_at_both_phases() {
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto envelope = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    assert(archive.status() == EvidenceArchive::Status::kOk);
    RetainedState retained(retained_config());
    Participant participant;
    participant.throw_prepare = true;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};
    assert(store.receive_exec(envelope, 5'000'000, receipt) == ReceivingStore::Outcome::kUnknown);
    assert(archive.live_records() == 0 && retained.live_lifetimes() == 0 &&
           replay.pending_count() == 0 && replay.history_uncertain() &&
           participant.cancels == 1 && participant.unknowns == 1);
    participant.throw_prepare = false;
    assert(store.receive_exec(envelope, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  }
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    const auto envelope = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    assert(archive.status() == EvidenceArchive::Status::kOk);
    RetainedState retained(retained_config());
    Participant participant;
    participant.throw_commit = true;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};
    assert(store.receive_exec(envelope, 5'000'000, receipt) == ReceivingStore::Outcome::kUnknown);
    assert(receipt.revision.generation == 0 && receipt.evidence.generation == 0);
    assert(replay.history_uncertain() && replay.pending_count() == 1 && participant.unknowns == 1);
    participant.throw_commit = false;
    assert(store.receive_exec(envelope, 5'000'001, receipt) == ReceivingStore::Outcome::kUnknown);
  }
}

void test_all_v2_modalities_commit_once_retry_and_archive_exact_bytes() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  assert(archive.status() == EvidenceArchive::Status::kOk);
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);

  const std::array<TestModality, 5> modalities{
      TestModality::kExec, TestModality::kConnect, TestModality::kFile,
      TestModality::kFork, TestModality::kExit};
  for (std::size_t i = 0; i < modalities.size(); ++i) {
    const auto sequence = i + 1;
    const auto envelope = make_signed_observation(modalities[i], sequence, trusted_keys);
    const auto verified = ProtoDecoder::parse_and_verify_evidence_object(
        envelope.data(), envelope.size(), trusted_keys);
    assert(verified.has_value());
    ReceivingStore::Receipt receipt{};
    if (modalities[i] == TestModality::kExec) {
      const auto now = 5'000'000 + sequence * 100;
      assert(store.receive_exec(envelope, now, receipt) ==
             ReceivingStore::Outcome::kAccepted);
      assert(receipt.modality == ReceivingStore::Modality::kExec &&
             receipt.revision.generation != 0);
    } else {
      const auto now = 5'000'000 + sequence * 100;
      const auto outcome = store.receive_observation(envelope, now, receipt);
      if (outcome != ReceivingStore::Outcome::kAccepted)
        std::fprintf(stderr, "modality sequence=%zu outcome=%u pending=%zu hist=%d archive=%u retained=%zu prep=%u commit=%u unknown=%u\n", sequence,
                     static_cast<unsigned>(outcome), replay.pending_count(), replay.history_uncertain(),
                     archive.live_records(), retained.live_revisions(), participant.prepares,
                     participant.commits, participant.unknowns);
      assert(outcome == ReceivingStore::Outcome::kAccepted);
      assert(receipt.revision.generation == 0 && receipt.revision.slot == 0);
    }
    assert(receipt.evidence.generation != 0 && receipt.evidence.length == envelope.size());
    assert(receipt.producer_epoch == 7 && receipt.producer_sequence == sequence);
    assert(receipt.payload_digest == hash_bytes(verified->get().raw_payload));
    std::vector<std::uint8_t> archived(envelope.size());
    std::size_t bytes_read = 0;
    assert(archive.read_into(receipt.evidence, archived, bytes_read) ==
           EvidenceArchive::Status::kOk);
    assert(bytes_read == envelope.size() && archived == envelope);
    std::array<std::uint8_t, 32> archived_digest{};
    blake3_hasher archive_hash;
    blake3_hasher_init(&archive_hash);
    blake3_hasher_update(&archive_hash, archived.data(), archived.size());
    blake3_hasher_finalize(&archive_hash, archived_digest.data(), archived_digest.size());
    assert(archived_digest == receipt.evidence.digest);

    const auto commits_before_retry = participant.commits;
    const auto finalizations_before_retry = participant.finalizations;
    ReceivingStore::Receipt retry{};
    assert(store.receive_observation(envelope, 5'000'001 + sequence * 100, retry) ==
           ReceivingStore::Outcome::kDuplicate);
    if (modalities[i] != TestModality::kExec)
      assert(retry.context_incomplete == receipt.context_incomplete);
    assert(participant.commits == commits_before_retry);
    assert(participant.finalizations == finalizations_before_retry);
  }
  assert(archive.live_records() == modalities.size());
  assert(retained.live_lifetimes() == 2 && retained.live_revisions() == 1);
  assert(participant.prepares == modalities.size() && participant.commits == modalities.size());
  assert(participant.finalizations == modalities.size());
}

void test_exit_requires_known_lifetime_and_preserves_replay_on_refusal() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto exit_envelope = make_signed_observation(TestModality::kExit, 2, trusted_keys);
  auto exec_envelope = make_signed_exec(1, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  assert(store.receive_observation(exit_envelope, 5'000'000, receipt) ==
         ReceivingStore::Outcome::kIncomplete);
  assert(receipt.evidence.generation == 0 && replay.pending_count() == 0 &&
         archive.live_records() == 0 && participant.prepares == 0 && participant.cancels == 0);

  assert(store.receive_observation(exec_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(retained.live_lifetimes() == 1 && retained.live_revisions() == 1);
  assert(store.receive_observation(exit_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.revision.generation == 0 && receipt.revision.slot == 0);
  assert(archive.live_records() == 2 && replay.pending_count() == 0);
}

void test_exit_transaction_cancels_before_pending_and_commits_actual_exit() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto exec_envelope = make_signed_exec(1, trusted_keys);
  auto exit_envelope = make_signed_observation(TestModality::kExit, 2, trusted_keys);
  auto reexec_envelope = make_signed_exec(3, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  assert(store.receive_observation(exec_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(retained.live_lifetimes() == 1 && retained.live_revisions() == 1);

  participant.reject_prepare = true;
  const auto commits_before_refusal = participant.commits;
  assert(store.receive_observation(exit_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(participant.cancels == 1 && participant.commits == commits_before_refusal);
  assert(archive.live_records() == 1 && replay.pending_count() == 0 &&
         retained.live_lifetimes() == 1 && retained.live_revisions() == 1);
  assert(retained.reclaim(1'300'000 + RetainedState::kRequiredRetentionNs) == 0);

  participant.reject_prepare = false;
  assert(store.receive_observation(exit_envelope, 5'000'003, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.revision.generation == 0 && retained.live_lifetimes() == 1 &&
         retained.live_revisions() == 1 && archive.live_records() == 2 &&
         replay.pending_count() == 0);
  const auto commits_before_reexec = participant.commits;
  assert(store.receive_observation(reexec_envelope, 5'000'004, receipt) ==
         ReceivingStore::Outcome::kIncomplete);
  assert(participant.commits == commits_before_reexec && archive.live_records() == 2 &&
         replay.pending_count() == 0 && retained.live_revisions() == 1);
  assert(retained.reclaim(1'300'000 + RetainedState::kRequiredRetentionNs - 1) == 0);
  const auto reclaimed = store.reclaim(1'300'000 + RetainedState::kRequiredRetentionNs);
  assert(reclaimed.lifetimes_reclaimed == 1 &&
         reclaimed.retained_status == RetainedState::Status::kOk &&
         reclaimed.archive_status == EvidenceArchive::Status::kOk);
  assert(retained.live_lifetimes() == 0 && retained.live_revisions() == 0);
}

void test_post_pending_exit_participant_failure_is_unknown() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto exec_envelope = make_signed_exec(1, trusted_keys);
  auto exit_envelope = make_signed_observation(TestModality::kExit, 2, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  assert(store.receive_observation(exec_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  participant.reject_commit = true;
  assert(store.receive_observation(exit_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kUnknown);
  assert(receipt.evidence.generation == 0 && receipt.revision.generation == 0 &&
         replay.history_uncertain() && replay.pending_count() == 1 && participant.unknowns == 1);
  assert(archive.live_records() == 2 && retained.live_lifetimes() == 1 &&
         retained.live_revisions() == 1);
  participant.reject_commit = false;
  assert(store.receive_observation(exit_envelope, 5'000'003, receipt) ==
         ReceivingStore::Outcome::kUnknown);
}

void test_same_boot_reopen_marks_fresh_receipt_context_incomplete() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto first_envelope = make_signed_exec(1, trusted_keys);
  auto fresh_envelope = make_signed_exec(2, trusted_keys);
  std::string error;
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  ReceivingStore::Receipt receipt{};
  {
    LocalV2Replay replay;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    RetainedState first_retained(retained_config());
    Participant first_participant;
    ReceivingStore first_store(replay, archive, first_retained, trusted_keys, first_participant);
    assert(first_store.receive_exec(first_envelope, 5'000'001, receipt) ==
           ReceivingStore::Outcome::kAccepted);
    assert(!receipt.context_incomplete);
  }  // A receiver restart releases the private journal's exclusive lock.

  LocalV2Replay reopened;
  assert(reopened.open(dir.file("replay.bin"), kBoot, 5'000'002, error));
  assert(reopened.history_uncertain());
  RetainedState recovered_retained(retained_config());
  Participant recovered_participant;
  recovered_participant.require_incomplete_context_before_prepare = true;
  ReceivingStore recovered_store(reopened, archive, recovered_retained, trusted_keys,
                                 recovered_participant);
  assert(recovered_store.receive_exec(first_envelope, 5'000'003, receipt) ==
         ReceivingStore::Outcome::kDuplicate);
  assert(receipt.context_incomplete && recovered_participant.prepares == 0 &&
         recovered_participant.commits == 0);

  assert(recovered_store.receive_exec(fresh_envelope, 5'000'004, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.context_incomplete && recovered_participant.unknowns == 2 &&
         recovered_participant.prepares == 1 && recovered_participant.commits == 1);
  const auto commits_before_retry = recovered_participant.commits;
  assert(recovered_store.receive_exec(fresh_envelope, 5'000'005, receipt) ==
         ReceivingStore::Outcome::kDuplicate);
  assert(receipt.context_incomplete && recovered_participant.commits == commits_before_retry);
}

void test_replay_gap_receipt_is_incomplete_before_participant_commit() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto first_envelope = make_signed_exec(1, trusted_keys);
  auto gap_envelope = make_signed_exec(3, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  participant.require_incomplete_context_before_commit = true;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  assert(store.receive_exec(first_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(!receipt.context_incomplete);
  assert(store.receive_exec(gap_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.replay_gap && receipt.context_incomplete && participant.unknowns == 1);
  const auto prepares = participant.prepares;
  const auto commits = participant.commits;
  assert(store.receive_exec(gap_envelope, 5'000'003, receipt) ==
         ReceivingStore::Outcome::kDuplicate);
  assert(receipt.context_incomplete && participant.prepares == prepares &&
         participant.commits == commits);
}

void test_store_owned_exec_archive_pin_survives_live_lifetime_and_coordinated_reclaim() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto exec_envelope = make_signed_exec(1, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt exec_receipt{};
  assert(store.receive_exec(exec_envelope, 5'000'001, exec_receipt) ==
         ReceivingStore::Outcome::kAccepted);
  std::vector<std::uint8_t> bytes(exec_envelope.size());
  std::size_t bytes_read{};
  assert(archive.read_into(exec_receipt.evidence, bytes, bytes_read) ==
         EvidenceArchive::Status::kOk);
  assert(bytes_read == exec_envelope.size() && bytes == exec_envelope);
  assert(archive.reclaim(61'000'000'000ULL, 1'000'000'000ULL) ==
         EvidenceArchive::Status::kPinned);
  assert(archive.read_into(exec_receipt.evidence, bytes, bytes_read) ==
         EvidenceArchive::Status::kOk && bytes == exec_envelope);
}

void test_store_coordinated_reclaim_preserves_proof_pins_and_stale_generations() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto exec_envelope = make_signed_exec(1, trusted_keys);
  auto exit_envelope = make_signed_observation(TestModality::kExit, 2, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt exec_receipt{};
  ReceivingStore::Receipt exit_receipt{};
  assert(store.receive_exec(exec_envelope, 5'000'001, exec_receipt) ==
         ReceivingStore::Outcome::kAccepted);
  const auto exec_ref = exec_receipt.evidence;
  const auto revision = exec_receipt.revision;
  assert(store.receive_observation(exit_envelope, 5'000'002, exit_receipt) ==
         ReceivingStore::Outcome::kAccepted);
  const auto exit_ref = exit_receipt.evidence;
  const auto lifetime_due = 1'300'000 + RetainedState::kRequiredRetentionNs;

  RetainedState::RevisionView view{};
  assert(retained.pin(revision, RetainedState::PinKind::kProposalProof) ==
         RetainedState::Status::kOk);
  assert(retained.reclaim(lifetime_due) == 0);
  assert(retained.last_reclaim_status() == RetainedState::Status::kOk);
  auto reclaim = store.reclaim(lifetime_due);
  assert(reclaim.lifetimes_reclaimed == 0 &&
         reclaim.retained_status == RetainedState::Status::kOk &&
         reclaim.archive_status == EvidenceArchive::Status::kPinned);
  assert(retained.resolve(revision, view) == RetainedState::Status::kOk);
  std::vector<std::uint8_t> archived(exec_envelope.size());
  std::size_t bytes_read{};
  assert(archive.read_into(exec_ref, archived, bytes_read) == EvidenceArchive::Status::kOk &&
         bytes_read == exec_envelope.size() && archived == exec_envelope);

  assert(retained.release(revision, RetainedState::PinKind::kProposalProof) ==
         RetainedState::Status::kOk);
  reclaim = store.reclaim(lifetime_due);
  assert(reclaim.lifetimes_reclaimed == 1 &&
         reclaim.retained_status == RetainedState::Status::kOk &&
         reclaim.archive_status == EvidenceArchive::Status::kOk);
  assert(retained.live_lifetimes() == 0 && retained.live_revisions() == 0 &&
         archive.live_records() == 1);
  assert(archive.read_into(exec_ref, archived, bytes_read) ==
         EvidenceArchive::Status::kStaleReference);

  constexpr std::uint64_t exit_observed_ns = 1'400'000;
  const auto all_records_due = exit_observed_ns + RetainedState::kRequiredRetentionNs;
  reclaim = store.reclaim(all_records_due);
  assert(reclaim.retained_status == RetainedState::Status::kOk &&
         reclaim.archive_status == EvidenceArchive::Status::kOk &&
         archive.live_records() == 0);
  std::array<std::uint8_t, 5> replacement_bytes{1, 2, 3, 4, 5};
  EvidenceArchive::Reservation archive_reservation{};
  assert(archive.prepare(replacement_bytes, all_records_due + 1, archive_reservation) ==
         EvidenceArchive::Status::kOk);
  EvidenceArchive::ArchiveRef replacement_ref{};
  assert(archive.commit(archive_reservation, replacement_ref) == EvidenceArchive::Status::kOk);
  assert(replacement_ref.generation > exec_ref.generation &&
         replacement_ref.generation > exit_ref.generation);
  assert(archive.read_into(exec_ref, archived, bytes_read) ==
         EvidenceArchive::Status::kStaleReference);
  std::vector<std::uint8_t> archived_exit(exit_envelope.size());
  assert(archive.read_into(exit_ref, archived_exit, bytes_read) ==
         EvidenceArchive::Status::kStaleReference);
}

void test_archive_unpin_failure_vetoes_retained_reclaim() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto exec_envelope = make_signed_exec(1, trusted_keys);
  auto exit_envelope = make_signed_observation(TestModality::kExit, 2, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  assert(store.receive_exec(exec_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  const auto exec_ref = receipt.evidence;
  const auto revision = receipt.revision;
  assert(store.receive_observation(exit_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  const auto lifetime_due = 1'300'000 + RetainedState::kRequiredRetentionNs;
  assert(retained.reclaim(lifetime_due) == 0);
  assert(retained.last_reclaim_status() == RetainedState::Status::kIncomplete);
  assert(archive.unpin(exec_ref) == EvidenceArchive::Status::kOk);

  const auto reclaim = store.reclaim(lifetime_due);
  assert(reclaim.lifetimes_reclaimed == 0 &&
         reclaim.retained_status == RetainedState::Status::kIncomplete &&
         reclaim.archive_status == EvidenceArchive::Status::kUnknown);
  assert(retained.live_lifetimes() == 1 && retained.live_revisions() == 1);
  RetainedState::RevisionView view{};
  assert(retained.resolve(revision, view) == RetainedState::Status::kOk);
  std::vector<std::uint8_t> archived(exec_envelope.size());
  std::size_t bytes_read{};
  assert(archive.read_into(exec_ref, archived, bytes_read) == EvidenceArchive::Status::kOk &&
         bytes_read == exec_envelope.size() && archived == exec_envelope);
}

void test_nonexec_lifetime_context_stays_incomplete_until_exec_attaches() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto connect_envelope = make_signed_observation(TestModality::kConnect, 1, trusted_keys);
  auto file_envelope = make_signed_observation(TestModality::kFile, 2, trusted_keys);
  auto exec_envelope = make_signed_exec(3, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  participant.require_incomplete_context_before_prepare = true;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  assert(store.receive_observation(connect_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.context_incomplete && receipt.revision.generation == 0 &&
         retained.live_lifetimes() == 1 && retained.live_revisions() == 0);
  const auto commits_after_connect = participant.commits;
  assert(store.receive_observation(connect_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kDuplicate);
  assert(receipt.context_incomplete && participant.commits == commits_after_connect);
  auto anchor = RetainedState::Anchor{};
  anchor.host_boot_id = boot_bytes();
  anchor.cgroup_id[0] = 42;
  anchor.birth_boottime_ns = 1'000'000;
  anchor.host_pid = 4242;
  anchor.mount_namespace_id = 4026531840ULL;
  RetainedState::RevisionRef latest{};
  assert(retained.latest_revision(anchor, latest) == RetainedState::Status::kIncomplete);

  assert(store.receive_observation(file_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.context_incomplete && receipt.revision.generation == 0 &&
         retained.live_lifetimes() == 1 && retained.live_revisions() == 0);
  assert(store.receive_exec(exec_envelope, 5'000'003, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.context_incomplete && receipt.revision.generation != 0 &&
         retained.live_lifetimes() == 1 && retained.live_revisions() == 1);
  assert(retained.latest_revision(anchor, latest) == RetainedState::Status::kOk);
}

void test_fork_lifetime_pair_refusal_is_atomic_and_fresh_control_succeeds() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto fork_envelope = make_signed_observation(TestModality::kFork, 1, trusted_keys);
  auto control_envelope = make_signed_observation(TestModality::kFile, 1, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  auto cfg = retained_config();
  cfg.lifetime_capacity = 1;
  RetainedState retained(cfg);
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  assert(store.receive_observation(fork_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(replay.pending_count() == 0 && archive.live_records() == 0 &&
         retained.live_lifetimes() == 0 && retained.live_revisions() == 0 &&
         participant.prepares == 0 && participant.commits == 0);
  assert(store.receive_observation(fork_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(replay.pending_count() == 0 && archive.live_records() == 0 &&
         retained.live_lifetimes() == 0 && participant.prepares == 0);
  assert(store.receive_observation(control_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(replay.pending_count() == 0 && retained.live_lifetimes() == 1 &&
         retained.live_revisions() == 0 && receipt.context_incomplete);
}

void test_fork_creates_two_lifetimes_then_nonexec_exit_reclaims_without_revision() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto fork_envelope = make_signed_observation(TestModality::kFork, 1, trusted_keys);
  auto exit_envelope = make_signed_observation(TestModality::kExit, 2, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  assert(store.receive_observation(fork_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.context_incomplete && receipt.revision.generation == 0 &&
         retained.live_lifetimes() == 2 && retained.live_revisions() == 0);
  auto parent = RetainedState::Anchor{};
  parent.host_boot_id = boot_bytes();
  parent.cgroup_id[0] = 42;
  parent.birth_boottime_ns = 1'000'000;
  parent.host_pid = 4242;
  parent.mount_namespace_id = 4026531840ULL;
  auto child = parent;
  child.cgroup_id[0] = 43;
  child.birth_boottime_ns = 1'050'000;
  child.host_pid = 4343;
  RetainedState::RevisionRef latest{};
  assert(retained.latest_revision(parent, latest) == RetainedState::Status::kIncomplete);
  assert(retained.latest_revision(child, latest) == RetainedState::Status::kIncomplete);

  assert(store.receive_observation(exit_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(receipt.context_incomplete && receipt.revision.generation == 0 &&
         retained.live_lifetimes() == 2 && retained.live_revisions() == 0);
  const auto due = 1'300'000 + RetainedState::kRequiredRetentionNs;
  const auto reclaimed = store.reclaim(due);
  assert(reclaimed.retained_status == RetainedState::Status::kOk &&
         reclaimed.archive_status == EvidenceArchive::Status::kOk &&
         reclaimed.lifetimes_reclaimed == 1 && retained.live_lifetimes() == 1 &&
         retained.live_revisions() == 0);
}

void test_legacy_exec_hooks_remain_compatible_and_refuse_nonexec_safely() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  const auto exec_envelope = make_signed_exec(1, trusted_keys);
  const auto connect_envelope = make_signed_observation(TestModality::kConnect, 2, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  LegacyExecParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};
  assert(store.receive_observation(exec_envelope, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(participant.prepares == 1 && participant.commits == 1);
  assert(store.receive_observation(connect_envelope, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kIncomplete);
  assert(archive.live_records() == 1 && replay.pending_count() == 0 &&
         participant.prepares == 1 && participant.commits == 1);
}

}  // namespace

void test_fork_causality_refusal_leaves_replay_and_archive_unconsumed() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, keys, participant);
  ReceivingStore::Receipt receipt{};
  // A child cannot be born after the reported fork observation, even when its
  // timestamp is in the past relative to receiver freshness validation.
  const auto future_child = make_signed_observation(TestModality::kFork, 1, keys,
      1'000'000, 1'250'000);
  assert(store.receive_observation(future_child, 5'000'000, receipt) ==
         ReceivingStore::Outcome::kInvalidCausality);
  const auto self_child = make_signed_observation(TestModality::kFork, 1, keys,
      1'000'000, 1'050'000, 4242);
  assert(store.receive_observation(self_child, 5'000'001, receipt) ==
         ReceivingStore::Outcome::kInvalidCausality);
  assert(replay.pending_count() == 0 && archive.live_records() == 0 &&
         participant.prepares == 0 && participant.commits == 0);
  const auto control = make_signed_observation(TestModality::kFork, 1, keys);
  assert(store.receive_observation(control, 5'000'002, receipt) ==
         ReceivingStore::Outcome::kAccepted);
  assert(participant.commits == 1 && archive.live_records() == 1);
}

void test_prior_admission_confirmation_is_required() {
  for(const auto modality:{TestModality::kExec,TestModality::kConnect,TestModality::kFile,TestModality::kFork}) {
    TempDir dir;ProtoDecoder::TrustedEvidenceKeys keys;
    const auto frame=make_signed_observation(modality,1,keys);
    LocalV2Replay replay;std::string error;
    assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
    EvidenceArchive archive({dir.file("archive"),1<<20,128,65536});
    RetainedState retained(retained_config());Participant participant;
    ReceivingStore store(replay,archive,retained,keys,participant);ReceivingStore::Receipt receipt{};
    assert(store.receive_observation(frame,5'000'001,receipt)==ReceivingStore::Outcome::kAccepted);
    assert(participant.confirmations==0 && participant.prepares==1 && participant.commits==1);
    auto forged=frame;forged.back()^=1;
    assert(store.receive_observation(forged,5'000'002,receipt)==ReceivingStore::Outcome::kUnauthenticated);
    assert(participant.confirmations==0);
    const std::array<std::pair<AdmissionParticipant::Status,ReceivingStore::Outcome>,4> cases{{
      {AdmissionParticipant::Status::kResourceLimit,ReceivingStore::Outcome::kResourceLimit},
      {AdmissionParticipant::Status::kIncomplete,ReceivingStore::Outcome::kIncomplete},
      {AdmissionParticipant::Status::kInvalidCausality,ReceivingStore::Outcome::kInvalidCausality},
      {AdmissionParticipant::Status::kOk,ReceivingStore::Outcome::kDuplicate}}};
    for(size_t i=0;i<cases.size();++i){
      participant.prior_status=cases[i].first;
      assert(store.receive_observation(frame,5'000'010+i,receipt)==cases[i].second);
      assert(participant.confirmations==i+1 && participant.prior_inputs_valid);
      assert(participant.prepares==1 && participant.commits==1 && participant.finalizations==1);
      assert(archive.live_records()==1 && replay.pending_count()==0);
    }
    participant.prior_status=AdmissionParticipant::Status::kUnknown;
    assert(store.receive_observation(frame,5'000'020,receipt)==ReceivingStore::Outcome::kUnknown && receipt.context_incomplete);
    const auto fresh=make_signed_observation(modality,2,keys);
    participant.prior_status=AdmissionParticipant::Status::kOk;
    assert(store.receive_observation(fresh,5'000'021,receipt)==ReceivingStore::Outcome::kUnknown);
    assert(participant.prepares==1 && participant.commits==1 && archive.live_records()==1);
    // A new receiving context stands in for separately validated recovery in
    // this component oracle. Actual process/journal recovery is a later gate.
    ReceivingStore recovered(replay,archive,retained,keys,participant);
    assert(recovered.receive_observation(frame,5'000'022,receipt)==ReceivingStore::Outcome::kDuplicate);
    assert(participant.prepares==1 && participant.commits==1);
    assert(recovered.receive_observation(fresh,5'000'023,receipt)==ReceivingStore::Outcome::kAccepted);
    assert(participant.prepares==2 && participant.commits==2 && archive.live_records()==2);
  }
}

void test_replay_commit_without_receiving_witness_is_not_admission() {
  TempDir dir;ProtoDecoder::TrustedEvidenceKeys keys;const auto frame=make_signed_exec(1,keys);
  const auto verified=ProtoDecoder::parse_and_verify_evidence_object(frame.data(),frame.size(),keys);assert(verified);
  const auto& parsed=verified->get();
  const auto signer=hash_bytes({reinterpret_cast<const uint8_t*>(parsed.verified_signer_key_id.data()),parsed.verified_signer_key_id.size()});
  LocalV2Replay replay;std::string error;assert(replay.open(dir.file("replay"),kBoot,5'000'000,error));
  const auto pending=replay.prepare(signer,kBoot,7,1,hash_bytes(parsed.raw_payload),5'000'001);
  assert(pending.ticket && replay.commit(*pending.ticket));
  EvidenceArchive archive({dir.file("archive"),1<<20,128,65536});RetainedState retained(retained_config());
  Participant participant;participant.prior_status=AdmissionParticipant::Status::kUnknown;
  ReceivingStore store(replay,archive,retained,keys,participant);ReceivingStore::Receipt receipt{};
  assert(store.receive_exec(frame,5'000'002,receipt)==ReceivingStore::Outcome::kUnknown);
  assert(participant.confirmations==1 && participant.prior_inputs_valid && participant.prepares==0 && participant.commits==0);
  assert(archive.live_records()==0 && retained.live_lifetimes()==0 && retained.live_revisions()==0);
}

void test_admit_reservation_token_move_and_cancellation() {
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  auto envelope1 = make_signed_exec(1, trusted_keys);
  auto envelope2 = make_signed_exec(2, trusted_keys);
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config());
  Participant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  // 1. Prepare envelope1 and verify token state before PENDING
  AdmitReservationToken token1;
  assert(store.prepare_admission(envelope1, 5'000'000, token1, receipt, true) ==
         ReceivingStore::Outcome::kAccepted);
  assert(token1.is_valid());
  assert(token1.has_archive() && token1.has_retained() && token1.has_participant());
  assert(token1.has_window() && token1.has_traversal_scratch() &&
         token1.has_counterfactual() && token1.has_proposal());
  assert(store.window_pool().allocated_bytes() > 0);
  assert(store.traversal_pool().available_slots() == 31);
  assert(store.counterfactual_pool().available_slots() == 31);
  assert(store.proposal_pool().available_slots() == 31);
  assert(token1.retained_kind() == AdmitReservationToken::RetainedKind::kExec);
  assert(replay.pending_count() == 0);
  assert(archive.live_records() == 1);
  assert(participant.prepares == 1 && participant.commits == 0);

  // 2. Test move construction: token2 takes ownership of token1
  AdmitReservationToken token2(std::move(token1));
  assert(!token1.is_valid());
  assert(token2.is_valid());
  assert(token2.has_archive() && token2.has_retained() && token2.has_participant());
  assert(token2.has_window() && token2.has_traversal_scratch() &&
         token2.has_counterfactual() && token2.has_proposal());

  // 3. Test explicit cancel() on token2
  assert(token2.cancel());
  assert(!token2.is_valid());
  assert(store.window_pool().allocated_bytes() == 0);
  assert(store.traversal_pool().available_slots() == 32);
  assert(store.counterfactual_pool().available_slots() == 32);
  assert(store.proposal_pool().available_slots() == 32);
  assert(participant.cancels == 1);
  assert(archive.live_records() == 0 && retained.live_lifetimes() == 0 && retained.live_revisions() == 0);
  assert(replay.pending_count() == 0);

  // 4. Re-admit envelope1: should succeed with zero duplicate error
  assert(store.receive_exec(envelope1, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(archive.live_records() == 1 && retained.live_lifetimes() == 1 && retained.live_revisions() == 1);
  assert(participant.commits == 1);

  // 5. Test move assignment and scope-exit cancellation
  {
    AdmitReservationToken token3;
    assert(store.prepare_admission(envelope2, 5'000'002, token3, receipt, true) ==
           ReceivingStore::Outcome::kAccepted);
    assert(token3.is_valid());
    AdmitReservationToken token4;
    token4 = std::move(token3);
    assert(!token3.is_valid());
    assert(token4.is_valid());
    // token4 goes out of scope here: destructor must invoke cancel() safely
  }
  assert(participant.cancels == 2);
  assert(archive.live_records() == 1 && retained.live_revisions() == 1);
  assert(replay.pending_count() == 0);

  // 6. envelope2 was cancelled before PENDING; re-submitting must succeed
  assert(store.receive_exec(envelope2, 5'000'003, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(archive.live_records() == 2 && retained.live_revisions() == 2);
  assert(participant.commits == 2);
}

void test_independent_resource_exhaustion_and_recovery() {
  // Case A: EvidenceArchive capacity exhaustion and recovery
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto first = make_signed_observation(TestModality::kFile, 1, trusted_keys);
    auto second = make_signed_observation(TestModality::kFile, 2, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 1, 65536});
    RetainedState retained(retained_config());
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    // First observation commits and fills the single archive slot (1/1)
    assert(store.receive_observation(first, 5'000'000, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1);

    // Second observation is refused with kResourceLimit due to archive capacity
    assert(store.receive_observation(second, 5'000'001, receipt) == ReceivingStore::Outcome::kResourceLimit);
    assert(replay.pending_count() == 0);
    assert(archive.live_records() == 1);

    // Reclaim past retention window (file observation has no retained pin, archive frees slot)
    const auto due = 5'000'000 + RetainedState::kRequiredRetentionNs + 1;
    const auto reclaimed = store.reclaim(due);
    assert(reclaimed.retained_status == RetainedState::Status::kOk);
    assert(reclaimed.archive_status == EvidenceArchive::Status::kOk);
    assert(archive.live_records() == 0);

    // Now submit a fresh observation at time > due: succeeds cleanly!
    auto third = make_signed_observation(TestModality::kFile, 3, trusted_keys,
                                         due + 500'000, 1'050'000, 4343,
                                         due + 50'000'000, due + 1'000'000);
    const auto now_after_reclaim = due + 2'000'000;
    assert(store.receive_observation(third, now_after_reclaim, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1);
  }

  // Case B: RetainedState revision capacity exhaustion and recovery
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto exec_env = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    auto cfg = retained_config();
    cfg.revision_capacity = 1;
    RetainedState retained(cfg);
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    // Hold the single revision slot with an uncommitted reservation
    RetainedState::Reservation blocking_rev{};
    RetainedState::ExecInput input{};
    input.anchor.host_boot_id = boot_bytes();
    input.anchor.cgroup_id[0] = 99;
    input.anchor.birth_boottime_ns = 1'000'000;
    input.anchor.host_pid = 9999;
    input.anchor.mount_namespace_id = 4026531840ULL;
    input.resource_key = "/usr/bin/blocking";
    input.observed_boottime_ns = 1'200'000;
    input.signer_id[0] = 9;
    input.evidence.append_log_offset = 64;
    input.evidence.archive_generation = 1;
    input.evidence.length = 128;
    input.evidence.producer_epoch = 1;
    input.evidence.sequence = 1;
    assert(retained.prepare_exec(input, 5'000'000, blocking_rev) == RetainedState::Status::kOk);
    assert(retained.live_revisions() == 0);

    // Exec refused due to revision capacity limit
    assert(store.receive_exec(exec_env, 5'000'001, receipt) == ReceivingStore::Outcome::kResourceLimit);
    assert(replay.pending_count() == 0);
    assert(retained.live_revisions() == 0);

    // Cancel the blocking reservation to restore capacity
    assert(retained.cancel_exec(blocking_rev) == RetainedState::Status::kOk);
    assert(retained.live_revisions() == 0);

    // Now re-submit exact same exec: succeeds cleanly!
    assert(store.receive_exec(exec_env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(retained.live_revisions() == 1);
  }

  // Case C: RetainedState lifetime capacity exhaustion and recovery
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto exec_env = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    auto cfg = retained_config();
    cfg.lifetime_capacity = 1;
    RetainedState retained(cfg);
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    // Hold the single lifetime slot with an uncommitted lifetime reservation
    RetainedState::LifetimeReservation blocking_life{};
    RetainedState::LifetimeObservation obs{};
    obs.anchor.host_boot_id = boot_bytes();
    obs.anchor.cgroup_id[0] = 88;
    obs.anchor.birth_boottime_ns = 1'000'000;
    obs.anchor.host_pid = 8888;
    obs.anchor.mount_namespace_id = 4026531840ULL;
    obs.observed_boottime_ns = 1'200'000;
    bool context_incomplete = false;
    assert(retained.prepare_lifetimes(std::span(&obs, 1), 5'000'000, context_incomplete, blocking_life) ==
           RetainedState::Status::kOk);
    assert(retained.live_lifetimes() == 0);

    // Exec refused due to lifetime capacity limit
    assert(store.receive_exec(exec_env, 5'000'001, receipt) == ReceivingStore::Outcome::kResourceLimit);
    assert(replay.pending_count() == 0);
    assert(retained.live_lifetimes() == 0);

    // Cancel the blocking reservation to restore capacity
    assert(retained.cancel_lifetimes(blocking_life) == RetainedState::Status::kOk);
    assert(retained.live_lifetimes() == 0);

    // Now re-submit exact same exec: succeeds cleanly!
    assert(store.receive_exec(exec_env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(retained.live_lifetimes() == 1);
  }

  // Case D: AdmissionParticipant work capacity exhaustion and recovery
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto exec_env = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    RetainedState retained(retained_config());
    Participant participant;
    participant.reject_prepare = true;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    assert(store.receive_exec(exec_env, 5'000'000, receipt) == ReceivingStore::Outcome::kResourceLimit);
    assert(replay.pending_count() == 0);
    assert(participant.cancels == 1);
    assert(archive.live_records() == 0 && retained.live_revisions() == 0);

    participant.reject_prepare = false;

    // Re-submit exact same exec: succeeds cleanly!
    assert(store.receive_exec(exec_env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1 && retained.live_revisions() == 1);
    assert(participant.commits == 1);
  }
}

void test_f7_complete_all_resource_admit_reservation_token() {
  // Test Case 1: Comprehensive all-resource reservation acquisition, move, and cancel
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto env = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    RetainedState retained(retained_config());
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    AdmitReservationToken token;
    assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
           ReceivingStore::Outcome::kAccepted);
    assert(token.is_valid());
    // Verify all 7 resources are held
    assert(token.has_archive());
    assert(token.has_retained());
    assert(token.has_participant());
    assert(token.has_window());
    assert(token.has_traversal_scratch());
    assert(token.has_counterfactual());
    assert(token.has_proposal());

    // Verify replay WAL is completely uncommitted (pending_count == 0)
    assert(replay.pending_count() == 0);
    assert(!replay.history_uncertain());

    // Verify scratch buffers are pre-allocated and accessible
    assert(token.traversal_scratch().buffer != nullptr);
    assert(token.counterfactual_reservation().buffer != nullptr);
    assert(token.proposal_reservation().buffer != nullptr);
    assert(token.window_reservation().bytes > 0);

    // Cancel token: all resources must rollback safely in reverse order
    assert(token.cancel());
    assert(!token.is_valid());
    assert(replay.pending_count() == 0);
    assert(!replay.history_uncertain());
    assert(store.window_pool().allocated_bytes() == 0);
    assert(store.traversal_pool().available_slots() == 32);
    assert(store.counterfactual_pool().available_slots() == 32);
    assert(store.proposal_pool().available_slots() == 32);
    assert(archive.live_records() == 0);
    assert(retained.live_revisions() == 0);

    // Clean retry succeeds with zero duplicate error
    assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1);
    assert(retained.live_revisions() == 1);
    assert(participant.commits == 1);
  }

  // Test Case 2: Analytical Window capacity saturation leaves replay WAL uncommitted
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto env1 = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    RetainedState retained(retained_config());
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    // Artificially saturate window capacity to 0 bytes
    store.window_pool().set_capacity(10000, 0);

    AdmitReservationToken token;
    assert(store.prepare_admission(env1, 5'000'000, token, receipt, true) ==
           ReceivingStore::Outcome::kResourceLimit);
    assert(!token.is_valid());
    // Replay WAL MUST NOT be committed
    assert(replay.pending_count() == 0);
    assert(!replay.history_uncertain());
    // Upstream archive, retained, participant reservations rolled back in reverse order
    assert(archive.live_records() == 0);
    assert(retained.live_revisions() == 0);
    assert(participant.cancels == 1);

    // Restore window capacity
    store.window_pool().set_capacity(10000, 32 * ProtoDecoder::MAX_FRAME_SIZE);

    // Retry exact same envelope: must succeed cleanly without replay rejection
    assert(store.receive_exec(env1, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1);
    assert(retained.live_revisions() == 1);
    assert(participant.commits == 1);
  }

  // Test Case 3: DAG Traversal Scratch exhaustion leaves replay WAL uncommitted
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto env = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    RetainedState retained(retained_config());
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    // Exhaust scratch pool
    store.traversal_pool().set_capacity(0);

    AdmitReservationToken token;
    assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
           ReceivingStore::Outcome::kResourceLimit);
    assert(!token.is_valid());
    assert(replay.pending_count() == 0);
    assert(!replay.history_uncertain());
    assert(archive.live_records() == 0);
    assert(retained.live_revisions() == 0);
    assert(participant.cancels == 1);
    assert(store.window_pool().allocated_bytes() == 0);

    // Restore scratch capacity
    store.traversal_pool().set_capacity(32);

    // Clean retry succeeds
    assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1);
    assert(retained.live_revisions() == 1);
    assert(participant.commits == 1);
  }

  // Test Case 4: Counterfactual reservation exhaustion leaves replay WAL uncommitted
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto env = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    RetainedState retained(retained_config());
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    // Exhaust counterfactual reservation pool
    store.counterfactual_pool().set_capacity(0);

    AdmitReservationToken token;
    assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
           ReceivingStore::Outcome::kResourceLimit);
    assert(!token.is_valid());
    assert(replay.pending_count() == 0);
    assert(!replay.history_uncertain());
    assert(archive.live_records() == 0);
    assert(retained.live_revisions() == 0);
    assert(participant.cancels == 1);
    assert(store.window_pool().allocated_bytes() == 0);
    assert(store.traversal_pool().available_slots() == 32);

    // Restore counterfactual capacity
    store.counterfactual_pool().set_capacity(32);

    // Clean retry succeeds
    assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1);
    assert(retained.live_revisions() == 1);
  }

  // Test Case 5: Proposal buffer reservation exhaustion leaves replay WAL uncommitted
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto env = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    RetainedState retained(retained_config());
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    // Exhaust proposal pool
    store.proposal_pool().set_capacity(0);

    AdmitReservationToken token;
    assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
           ReceivingStore::Outcome::kResourceLimit);
    assert(!token.is_valid());
    assert(replay.pending_count() == 0);
    assert(!replay.history_uncertain());
    assert(archive.live_records() == 0);
    assert(retained.live_revisions() == 0);
    assert(participant.cancels == 1);
    assert(store.window_pool().allocated_bytes() == 0);
    assert(store.traversal_pool().available_slots() == 32);
    assert(store.counterfactual_pool().available_slots() == 32);

    // Restore proposal capacity
    store.proposal_pool().set_capacity(32);

    // Clean retry succeeds
    assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1);
    assert(retained.live_revisions() == 1);
  }

  // Test Case 6: Scope-exit RAII cancellation rolls back all 7 resources
  {
    TempDir dir;
    ProtoDecoder::TrustedEvidenceKeys trusted_keys;
    auto env = make_signed_exec(1, trusted_keys);
    LocalV2Replay replay;
    std::string error;
    assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
    EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
    RetainedState retained(retained_config());
    Participant participant;
    ReceivingStore store(replay, archive, retained, trusted_keys, participant);
    ReceivingStore::Receipt receipt{};

    {
      AdmitReservationToken token;
      assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
             ReceivingStore::Outcome::kAccepted);
      assert(token.is_valid());
      assert(store.window_pool().allocated_bytes() > 0);
      assert(store.traversal_pool().available_slots() == 31);
      assert(store.counterfactual_pool().available_slots() == 31);
      assert(store.proposal_pool().available_slots() == 31);
      // token goes out of scope here: RAII destructor must rollback all resources
    }

    assert(replay.pending_count() == 0);
    assert(!replay.history_uncertain());
    assert(store.window_pool().allocated_bytes() == 0);
    assert(store.traversal_pool().available_slots() == 32);
    assert(store.counterfactual_pool().available_slots() == 32);
    assert(store.proposal_pool().available_slots() == 32);
    assert(participant.cancels == 1);
    assert(archive.live_records() == 0);
    assert(retained.live_revisions() == 0);

    // Re-submission succeeds
    assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
    assert(archive.live_records() == 1);
    assert(retained.live_revisions() == 1);
  }
}

int main() {
  test_admit_reservation_token_move_and_cancellation();
  test_f7_complete_all_resource_admit_reservation_token();
  test_independent_resource_exhaustion_and_recovery();
  test_prior_admission_confirmation_is_required();
  test_replay_commit_without_receiving_witness_is_not_admission();
  test_reservation_failure_does_not_consume_replay_identity();
  test_post_pending_participant_failure_is_unknown();
  test_replay_commit_failure_cancels_private_participant_work();
  test_compact_capacity_refusal_does_not_consume_replay_identity();
  test_expiry_and_causality_have_distinct_outcomes_and_binding();
  test_compact_duplicate_does_not_fabricate_assessment_completion();
  test_participant_exceptions_are_contained_at_both_phases();
  test_all_v2_modalities_commit_once_retry_and_archive_exact_bytes();
  test_exit_requires_known_lifetime_and_preserves_replay_on_refusal();
  test_exit_transaction_cancels_before_pending_and_commits_actual_exit();
  test_post_pending_exit_participant_failure_is_unknown();
  test_same_boot_reopen_marks_fresh_receipt_context_incomplete();
  test_replay_gap_receipt_is_incomplete_before_participant_commit();
  test_store_owned_exec_archive_pin_survives_live_lifetime_and_coordinated_reclaim();
  test_store_coordinated_reclaim_preserves_proof_pins_and_stale_generations();
  test_archive_unpin_failure_vetoes_retained_reclaim();
  test_nonexec_lifetime_context_stays_incomplete_until_exec_attaches();
  test_fork_lifetime_pair_refusal_is_atomic_and_fresh_control_succeeds();
  test_fork_creates_two_lifetimes_then_nonexec_exit_reclaims_without_revision();
  test_fork_causality_refusal_leaves_replay_and_archive_unconsumed();
  test_legacy_exec_hooks_remain_compatible_and_refuse_nonexec_safely();
}
