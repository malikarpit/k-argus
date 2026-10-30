#include "kargus/assess/receiving_store.hpp"

#include "blake3.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <fcntl.h>
#include <iostream>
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

struct TempDir {
  std::string path;
  TempDir() {
    auto pattern = std::filesystem::canonical(std::filesystem::temp_directory_path()).string() +
                   "/kargus-f7-adversarial.XXXXXX";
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

std::vector<std::uint8_t> make_signed_exec(
    std::uint64_t sequence, ProtoDecoder::TrustedEvidenceKeys& trusted_keys,
    std::uint64_t birth_time_ns = 1'000'000,
    const std::string& cgroup_name = kCgroup) {
  std::vector<std::uint8_t> anchor;
  encode_string(1, kBoot, anchor);
  encode_string(2, cgroup_name, anchor);
  encode_integer(3, birth_time_ns, anchor);
  encode_integer(4, 4242, anchor);
  encode_integer(5, 4026531840ULL, anchor);

  std::vector<std::uint8_t> modality_payload;
  encode_bytes(1, anchor, modality_payload);
  encode_string(2, "/usr/bin/fixture", modality_payload);

  std::vector<std::uint8_t> temporal;
  const auto event_time = 1'100'000 + sequence * 100'000;
  encode_integer(1, event_time, temporal);
  encode_integer(2, event_time + 100'000, temporal);
  encode_integer(3, event_time + 200'000, temporal);
  encode_integer(4, event_time + 300'000, temporal);
  encode_integer(5, 100'000'000'000ULL, temporal);

  std::vector<std::uint8_t> observation;
  encode_string(1, "event-" + std::to_string(sequence), observation);
  encode_bytes(2, temporal, observation);
  encode_integer(3, 1, observation); // exec
  encode_integer(4, sequence, observation);
  encode_bytes(5, modality_payload, observation);

  std::vector<std::uint8_t> local_v2;
  encode_bytes(1, observation, local_v2);
  encode_integer(2, 7, local_v2);
  encode_integer(3, sequence, local_v2);
  encode_integer(4, 1, local_v2);
  encode_integer(5, 1, local_v2);

  std::array<std::uint8_t, 32> seed{};
  seed[0] = 9;  // Deterministic Ed25519 seed
  using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
  Pkey private_key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                 seed.data(), seed.size()), EVP_PKEY_free);
  assert(private_key);
  std::array<std::uint8_t, 32> public_key{};
  std::size_t public_length = public_key.size();
  assert(EVP_PKEY_get_raw_public_key(private_key.get(), public_key.data(), &public_length) == 1);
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

  std::vector<std::uint8_t> payload_type;
  encode_string(1, kV2Type, payload_type);
  encode_bytes(2, local_v2, payload_type);
  std::vector<std::uint8_t> signature_entry;
  encode_string(1, signer_key_id, signature_entry);
  encode_bytes(2, signature, signature_entry);
  encode_bytes(3, signature_entry, payload_type);
  return payload_type;
}

std::array<std::uint8_t, 16> boot_bytes() {
  const std::array<std::uint8_t, 16> result{
      0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x12, 0xd3,
      0xa4, 0x56, 0x42, 0x66, 0x14, 0x17, 0x40, 0x00};
  return result;
}

RetainedState::Config retained_config(std::size_t revisions = 64, std::size_t lifetimes = 64) {
  RetainedState::Config cfg{};
  cfg.local_boot_id = boot_bytes();
  cfg.lifetime_capacity = lifetimes;
  cfg.revision_capacity = revisions;
  cfg.resource_capacity = 64;
  cfg.signer_capacity = 16;
  cfg.test_only_allow_zero_index_key = true;
  return cfg;
}

struct TestParticipant final : AdmissionParticipant {
  Status prepare_exec(const VerifiedEvidence&, const RetainedState::EvidenceRef&,
                      std::uint64_t, Reservation& out) override {
    if (reject_prepare) return Status::kResourceLimit;
    out.token = ++next_token;
    return Status::kOk;
  }
  Status commit_exec(Reservation, RetainedState::RevisionRef) override {
    ++commits;
    return Status::kOk;
  }
  void cancel_exec(Reservation) noexcept override {
    ++cancels;
  }
  bool finalize_observation(Reservation) noexcept override {
    ++finalizations;
    return true;
  }
  void mark_unknown() noexcept override {
    ++unknowns;
  }

  bool reject_prepare{false};
  std::uint64_t next_token{0};
  std::size_t commits{0};
  std::size_t cancels{0};
  std::size_t finalizations{0};
  std::size_t unknowns{0};
};

} // namespace

// =========================================================================
// CHALLENGE 1: DAGTraversalScratchPool Exhaustion & Recovery
// =========================================================================
void test_dag_traversal_scratch_exhaustion() {
  std::cout << "[CHALLENGE 1] DAGTraversalScratchPool Exhaustion & Recovery\n";

  // Part A: Empirical stress on pool directly
  DAGTraversalScratchPool pool(32);
  assert(pool.capacity() == 32);
  assert(pool.available_slots() == 32);

  std::vector<DAGTraversalScratch> pool_res(32);
  for (std::size_t i = 0; i < 32; ++i) {
    assert(pool.prepare(pool_res[i]) == DAGTraversalScratchPool::Status::kOk);
    assert(pool_res[i].active);
    assert(pool_res[i].buffer != nullptr);
    assert(pool_res[i].slot_index == i);
    assert(pool.available_slots() == 31 - i);
  }
  assert(pool.available_slots() == 0);

  // 33rd prepare must return kResourceLimit
  DAGTraversalScratch overflow_res{};
  assert(pool.prepare(overflow_res) == DAGTraversalScratchPool::Status::kResourceLimit);
  assert(!overflow_res.active);

  // Cancel slot 0 -> available_slots becomes 1
  pool.cancel(pool_res[0]);
  assert(!pool_res[0].active);
  assert(pool.available_slots() == 1);

  // Now overflow prepare succeeds
  assert(pool.prepare(overflow_res) == DAGTraversalScratchPool::Status::kOk);
  assert(overflow_res.active);
  assert(overflow_res.slot_index == 0);
  assert(pool.available_slots() == 0);

  // Commit overflow_res -> slot 0 released
  pool.commit(overflow_res);
  assert(pool.available_slots() == 1);

  // Out-of-order cancellations
  const std::array<std::size_t, 31> perm = {
      13, 31, 7, 22, 1, 15, 28, 4, 19, 10, 25, 2, 16, 29, 6,
      20, 11, 26, 3, 17, 30, 8, 23, 12, 27, 5, 21, 14, 24, 9, 18
  };
  for (std::size_t step = 0; step < 31; ++step) {
    const auto idx = perm[step];
    pool.cancel(pool_res[idx]);
    assert(pool.available_slots() == 2 + step);
  }
  assert(pool.available_slots() == 32);

  // Part B: Store Integration Exhaustion
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config(64, 64));
  TestParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  // Saturate store's traversal pool directly (hold all 32 slots)
  std::vector<DAGTraversalScratch> held_slots(32);
  for (std::size_t i = 0; i < 32; ++i) {
    assert(store.traversal_pool().prepare(held_slots[i]) == DAGTraversalScratchPool::Status::kOk);
  }
  assert(store.traversal_pool().available_slots() == 0);

  // Now prepare_admission MUST fail with kResourceLimit
  auto env = make_signed_exec(1, trusted_keys);
  AdmitReservationToken token;
  assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(!token.is_valid());
  // Pre-WAL Invariant: WAL uncommitted, zero pending, history not uncertain
  assert(replay.pending_count() == 0);
  assert(!replay.history_uncertain());
  assert(archive.live_records() == 0);
  assert(retained.live_revisions() == 0);
  assert(participant.cancels == 1); // Participant prepare was rolled back cleanly!

  // Release 1 slot from traversal pool
  store.traversal_pool().cancel(held_slots[0]);
  assert(store.traversal_pool().available_slots() == 1);

  // Now exact same envelope admits and commits cleanly!
  assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(archive.live_records() == 1);
  assert(retained.live_revisions() == 1);
  assert(participant.commits == 1);
  // Post-commit releases slot back to pool:
  assert(store.traversal_pool().available_slots() == 1);

  // Clean up remaining held slots
  for (std::size_t i = 1; i < 32; ++i) {
    store.traversal_pool().cancel(held_slots[i]);
  }
  assert(store.traversal_pool().available_slots() == 32);

  std::cout << "  ✔ PASS: DAGTraversalScratchPool bounded to 32 slots, fails before WAL, and recovers.\n";
}

// =========================================================================
// CHALLENGE 2: CounterfactualReservationPool Exhaustion & Recovery
// =========================================================================
void test_counterfactual_scratch_exhaustion() {
  std::cout << "[CHALLENGE 2] CounterfactualReservationPool Exhaustion & Recovery\n";

  // Direct pool test
  CounterfactualReservationPool pool(32);
  std::vector<CounterfactualReservation> res(32);
  for (std::size_t i = 0; i < 32; ++i) {
    assert(pool.prepare(res[i]) == CounterfactualReservationPool::Status::kOk);
    assert(res[i].buffer != nullptr);
  }
  assert(pool.available_slots() == 0);

  CounterfactualReservation overflow{};
  assert(pool.prepare(overflow) == CounterfactualReservationPool::Status::kResourceLimit);

  pool.cancel(res[0]);
  assert(pool.available_slots() == 1);
  assert(pool.prepare(overflow) == CounterfactualReservationPool::Status::kOk);
  pool.commit(overflow);
  assert(pool.available_slots() == 1);

  for (std::size_t i = 1; i < 32; ++i) {
    pool.cancel(res[i]);
  }
  assert(pool.available_slots() == 32);

  // Store integration test
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config(64, 64));
  TestParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  std::vector<CounterfactualReservation> held_slots(32);
  for (std::size_t i = 0; i < 32; ++i) {
    assert(store.counterfactual_pool().prepare(held_slots[i]) == CounterfactualReservationPool::Status::kOk);
  }
  assert(store.counterfactual_pool().available_slots() == 0);

  auto env = make_signed_exec(1, trusted_keys);
  AdmitReservationToken token;
  assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(!token.is_valid());
  assert(replay.pending_count() == 0);
  assert(!replay.history_uncertain());
  assert(archive.live_records() == 0);
  assert(retained.live_revisions() == 0);
  assert(participant.cancels == 1);
  assert(store.traversal_pool().available_slots() == 32); // Upstream traversal scratch rolled back!

  store.counterfactual_pool().cancel(held_slots[0]);
  assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(archive.live_records() == 1);
  assert(retained.live_revisions() == 1);
  assert(participant.commits == 1);

  for (std::size_t i = 1; i < 32; ++i) {
    store.counterfactual_pool().cancel(held_slots[i]);
  }
  assert(store.counterfactual_pool().available_slots() == 32);
  std::cout << "  ✔ PASS: CounterfactualReservationPool bounded to 32 slots, fails before WAL, and recovers.\n";
}

// =========================================================================
// CHALLENGE 3: ProposalReservationPool Exhaustion & Recovery
// =========================================================================
void test_proposal_scratch_exhaustion() {
  std::cout << "[CHALLENGE 3] ProposalReservationPool Exhaustion & Recovery\n";

  // Direct pool test
  ProposalReservationPool pool(32);
  std::vector<ProposalReservation> res(32);
  for (std::size_t i = 0; i < 32; ++i) {
    assert(pool.prepare(res[i]) == ProposalReservationPool::Status::kOk);
    assert(res[i].buffer != nullptr);
  }
  assert(pool.available_slots() == 0);

  ProposalReservation overflow{};
  assert(pool.prepare(overflow) == ProposalReservationPool::Status::kResourceLimit);

  pool.cancel(res[0]);
  assert(pool.available_slots() == 1);
  assert(pool.prepare(overflow) == ProposalReservationPool::Status::kOk);
  pool.commit(overflow);
  assert(pool.available_slots() == 1);

  for (std::size_t i = 1; i < 32; ++i) {
    pool.cancel(res[i]);
  }
  assert(pool.available_slots() == 32);

  // Store integration test
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config(64, 64));
  TestParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  std::vector<ProposalReservation> held_slots(32);
  for (std::size_t i = 0; i < 32; ++i) {
    assert(store.proposal_pool().prepare(held_slots[i]) == ProposalReservationPool::Status::kOk);
  }
  assert(store.proposal_pool().available_slots() == 0);

  auto env = make_signed_exec(1, trusted_keys);
  AdmitReservationToken token;
  assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(!token.is_valid());
  assert(replay.pending_count() == 0);
  assert(!replay.history_uncertain());
  assert(archive.live_records() == 0);
  assert(retained.live_revisions() == 0);
  assert(participant.cancels == 1);
  assert(store.counterfactual_pool().available_slots() == 32);
  assert(store.traversal_pool().available_slots() == 32);

  store.proposal_pool().cancel(held_slots[0]);
  assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(archive.live_records() == 1);
  assert(retained.live_revisions() == 1);
  assert(participant.commits == 1);

  for (std::size_t i = 1; i < 32; ++i) {
    store.proposal_pool().cancel(held_slots[i]);
  }
  assert(store.proposal_pool().available_slots() == 32);
  std::cout << "  ✔ PASS: ProposalReservationPool bounded to 32 slots, fails before WAL, and recovers.\n";
}

// =========================================================================
// CHALLENGE 4: Reverse-Order RAII Rollback on Downstream Exhaustion
// =========================================================================
void test_reverse_order_raii_rollback() {
  std::cout << "[CHALLENGE 4] Reverse-Order RAII Rollback on Downstream Exhaustion\n";
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config(64, 64));
  TestParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  // Artificially saturate ONLY proposal pool (7th and final reservation step)
  store.proposal_pool().set_capacity(0);

  auto env = make_signed_exec(1, trusted_keys);
  AdmitReservationToken token;

  // prepare_admission will reserve 1..6 successfully, then fail at 7 (proposal)
  assert(store.prepare_admission(env, 5'000'000, token, receipt, true) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(!token.is_valid());

  // Invariant assertions: All 6 upstream resources must be cleanly cancelled
  assert(store.counterfactual_pool().available_slots() == 32);
  assert(store.traversal_pool().available_slots() == 32);
  assert(store.window_pool().allocated_bytes() == 0);
  assert(participant.cancels == 1);
  assert(retained.live_revisions() == 0);
  assert(archive.live_records() == 0);

  // Invariant assertions: Replay WAL must be clean and uncommitted
  assert(replay.pending_count() == 0);
  assert(!replay.history_uncertain());

  // Restore proposal capacity
  store.proposal_pool().set_capacity(32);

  // Retry exact same envelope: must succeed cleanly!
  assert(store.receive_exec(env, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(archive.live_records() == 1);
  assert(retained.live_revisions() == 1);
  assert(participant.commits == 1);
  std::cout << "  ✔ PASS: Reverse-order RAII rollback cleanly releases all upstream reservations.\n";
}

// =========================================================================
// CHALLENGE 5: Out-of-Order Cancellations, Move Semantics & Idempotence
// =========================================================================
void test_out_of_order_cancellations_and_move_semantics() {
  std::cout << "[CHALLENGE 5] Out-of-Order Cancellations, Move Semantics & Idempotence\n";

  // Test pool reservation idempotence and move semantics directly
  DAGTraversalScratchPool pool(32);
  std::vector<DAGTraversalScratch> res(32);
  for (std::size_t i = 0; i < 32; ++i) {
    assert(pool.prepare(res[i]) == DAGTraversalScratchPool::Status::kOk);
  }
  assert(pool.available_slots() == 0);

  // Non-sequential cancellation permutation
  const std::array<std::size_t, 32> perm = {
      13, 0, 31, 7, 22, 1, 15, 28, 4, 19, 10, 25, 2, 16, 29, 6,
      20, 11, 26, 3, 17, 30, 8, 23, 12, 27, 5, 21, 14, 24, 9, 18
  };

  for (std::size_t step = 0; step < 32; ++step) {
    const auto idx = perm[step];
    assert(res[idx].active);
    pool.cancel(res[idx]);
    assert(!res[idx].active);
    // Double-cancel must be safe no-op
    pool.cancel(res[idx]);
    assert(pool.available_slots() == step + 1);
  }
  assert(pool.available_slots() == 32);

  // Test AdmitReservationToken Move Semantics & RAII Scope Destruction
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config(64, 64));
  TestParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  {
    auto env = make_signed_exec(100, trusted_keys, 2'000'000);
    AdmitReservationToken tokenA;
    assert(store.prepare_admission(env, 20'000'000, tokenA, receipt, true) ==
           ReceivingStore::Outcome::kAccepted);
    assert(tokenA.is_valid());
    assert(store.traversal_pool().available_slots() == 31);

    // Move construct: tokenB takes ownership, tokenA is disarmed
    AdmitReservationToken tokenB(std::move(tokenA));
    assert(!tokenA.is_valid());
    assert(tokenB.is_valid());
    assert(store.traversal_pool().available_slots() == 31);

    // Move assign: tokenC takes ownership, tokenB is disarmed
    AdmitReservationToken tokenC;
    tokenC = std::move(tokenB);
    assert(!tokenB.is_valid());
    assert(tokenC.is_valid());
    assert(store.traversal_pool().available_slots() == 31);

    // tokenC goes out of scope here: RAII destructor MUST cancel and release slot!
  }
  assert(store.traversal_pool().available_slots() == 32);
  assert(store.counterfactual_pool().available_slots() == 32);
  assert(store.proposal_pool().available_slots() == 32);
  assert(participant.cancels == 1);
  std::cout << "  ✔ PASS: Out-of-order cancellations, move semantics, and RAII scope exit verified.\n";
}

// =========================================================================
// CHALLENGE 6: Sustained Stream Throughput (1,000 sequential admissions)
// =========================================================================
void test_sustained_stream_throughput_1000_events() {
  std::cout << "[CHALLENGE 6] Sustained Stream Throughput (1,000 sequential admissions)\n";
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 4 << 20, 2048, 65536});
  RetainedState retained(retained_config(2000, 2000));
  TestParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  const auto start_time = std::chrono::steady_clock::now();

  for (std::uint64_t seq = 1; seq <= 1000; ++seq) {
    auto env = make_signed_exec(seq, trusted_keys, 1'000'000 + seq);
    const auto outcome = store.receive_exec(env, 5'000'000 + seq * 200'000, receipt);
    if (outcome != ReceivingStore::Outcome::kAccepted) {
      std::cerr << "  [FAIL] Sequence " << seq << " rejected with outcome "
                << static_cast<int>(outcome) << "!\n";
      assert(false);
    }
  }

  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - start_time).count();

  std::cout << "  ✔ Completed 1,000 events in " << elapsed_ms << " ms ("
            << (1000.0 / (elapsed_ms > 0 ? elapsed_ms : 1)) * 1000.0 << " events/sec)\n";

  // Assert all pools have ZERO leaked slots:
  assert(store.traversal_pool().available_slots() == 32);
  assert(store.counterfactual_pool().available_slots() == 32);
  assert(store.proposal_pool().available_slots() == 32);
  assert(replay.pending_count() == 0);
  assert(!replay.history_uncertain());
  assert(archive.live_records() == 1000);
  assert(retained.live_revisions() == 1000);
  assert(participant.commits == 1000);
  std::cout << "  ✔ PASS: 1,000-event sustained stream completed with 0 leaked slots.\n";
}

// =========================================================================
// CHALLENGE 7: AnalyticalWindowPool Target and Byte Saturation
// =========================================================================
void test_analytical_window_saturation() {
  std::cout << "[CHALLENGE 7] AnalyticalWindowPool Target and Byte Saturation\n";
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config(64, 64));
  TestParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  // 7A: Window count limit (max_windows = 2)
  store.window_pool().set_capacity(2, 32 * ProtoDecoder::MAX_FRAME_SIZE);

  auto env_a = make_signed_exec(1, trusted_keys, 1'000'000, "1001");
  assert(store.receive_exec(env_a, 5'000'001, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(store.window_pool().window_count() == 1);

  auto env_b = make_signed_exec(2, trusted_keys, 1'000'000, "1002");
  assert(store.receive_exec(env_b, 5'000'002, receipt) == ReceivingStore::Outcome::kAccepted);
  assert(store.window_pool().window_count() == 2);

  // 3rd distinct target fails with kResourceLimit
  auto env_c = make_signed_exec(3, trusted_keys, 1'000'000, "1003");
  AdmitReservationToken token_c;
  assert(store.prepare_admission(env_c, 5'000'003, token_c, receipt, true) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(!token_c.is_valid());
  assert(replay.pending_count() == 0);
  assert(!replay.history_uncertain());

  // Existing target "1001" CAN still be admitted (resubmit sequence 3 under existing target)
  auto env_a2 = make_signed_exec(3, trusted_keys, 1'000'000, "1001");
  assert(store.receive_exec(env_a2, 5'000'004, receipt) == ReceivingStore::Outcome::kAccepted);

  // 7B: Window byte limit
  // Set capacity to room for ~1 event (500 bytes)
  store.window_pool().set_capacity(10000, store.window_pool().allocated_bytes() + 100);
  auto env_overflow = make_signed_exec(4, trusted_keys, 1'000'000, "1001");
  AdmitReservationToken token_overflow;
  assert(store.prepare_admission(env_overflow, 5'000'005, token_overflow, receipt, true) ==
         ReceivingStore::Outcome::kResourceLimit);
  assert(!token_overflow.is_valid());
  assert(replay.pending_count() == 0);
  assert(!replay.history_uncertain());

  std::cout << "  ✔ PASS: AnalyticalWindowPool bounds targets and bytes, failing before WAL.\n";
}

// =========================================================================
// CHALLENGE 8: ADVERSARIAL DISCOVERY — Rolling Window Pruning & Target Lifecycle
// =========================================================================
void test_adversarial_window_pruning_and_target_leak() {
  std::cout << "[CHALLENGE 8] Adversarial Stress: Window Pruning & Target Lifecycle\n";
  TempDir dir;
  ProtoDecoder::TrustedEvidenceKeys trusted_keys;
  LocalV2Replay replay;
  std::string error;
  assert(replay.open(dir.file("replay.bin"), kBoot, 5'000'000, error));
  EvidenceArchive archive({dir.file("archive.bin"), 1 << 20, 16, 65536});
  RetainedState retained(retained_config(64, 64));
  TestParticipant participant;
  ReceivingStore store(replay, archive, retained, trusted_keys, participant);
  ReceivingStore::Receipt receipt{};

  // Test 8A: Verify whether commit_admission records timestamp_ns or 0
  auto env1 = make_signed_exec(1, trusted_keys);
  const std::uint64_t t1 = 5'000'000'000ULL; // 5.0 seconds
  assert(store.receive_exec(env1, t1, receipt) == ReceivingStore::Outcome::kAccepted);
  const auto bytes_after_1 = store.window_pool().allocated_bytes();
  assert(bytes_after_1 > 0);

  // Now advance time by 10 seconds (cutoff is 5 seconds):
  const std::uint64_t t2 = t1 + 10'000'000'000ULL; // 15.0 seconds
  store.window_pool().prune(t2);

  const auto bytes_after_prune = store.window_pool().allocated_bytes();
  std::cout << "  [OBSERVATION 8A] Bytes before prune: " << bytes_after_1
            << ", Bytes after 10s prune: " << bytes_after_prune << "\n";

  assert(bytes_after_prune == 0);
  assert(store.window_pool().window_count() == 0);
  if (bytes_after_prune == bytes_after_1) {
    std::cout << "  ⚠ VULNERABILITY CONFIRMED [ADV-F7-01]: ReceivingStore::commit_admission() does not pass "
              << "trusted_now_boottime_ns to window_pool_.commit(), causing entries to store timestamp_ns = 0, "
              << "rendering prune() completely inoperative (dead code). After 2MB of evidence, store PERMANENTLY REFUSES all admissions.\n";
  } else {
    std::cout << "  ✔ REMEDIATED [ADV-F7-01]: Prune succeeded, bytes pruned to 0, window_count to 0.\n";
  }

  // Test 8B: Target Cancellation Erase Anomaly
  {
    AnalyticalWindowPool pool;
    AnalyticalWindowReservation res1{}, res2{};
    assert(pool.prepare("target_X", 100, res1) == AnalyticalWindowPool::Status::kOk);
    assert(res1.is_new_target == true);
    assert(pool.window_count() == 1);

    // Prepare 2nd token for same target
    assert(pool.prepare("target_X", 100, res2) == AnalyticalWindowPool::Status::kOk);
    assert(res2.is_new_target == false);
    assert(pool.window_count() == 1);

    // Cancel token 1
    pool.cancel(res1);
    std::cout << "  [OBSERVATION 8B] window_count after cancelling token 1 (while token 2 active): "
              << pool.window_count() << "\n";
    assert(pool.window_count() == 1);
    if (pool.window_count() == 0) {
      std::cout << "  ⚠ VULNERABILITY CONFIRMED [ADV-F7-02]: active_targets_ erased 'target_X' while token 2 was still active!\n";
    } else {
      std::cout << "  ✔ REMEDIATED [ADV-F7-02]: Refcount held target_X active after cancelling token 1.\n";
    }

    // Now commit token 2
    pool.commit(res2, 1'000'000);
    std::cout << "  [OBSERVATION 8B] window_count after committing token 2: "
              << pool.window_count() << "\n";
    assert(pool.window_count() == 1);
  }

  // Test 8C: active_targets_ monotonicity (leak across time)
  {
    AnalyticalWindowPool pool;
    // Set max_windows = 3
    pool.set_capacity(3, 100'000);
    AnalyticalWindowReservation r1{}, r2{}, r3{};
    pool.prepare("target_1", 100, r1, 1'000'000'000ULL);
    pool.commit(r1, 1'000'000'000ULL);
    pool.prepare("target_2", 100, r2, 2'000'000'000ULL);
    pool.commit(r2, 2'000'000'000ULL);
    pool.prepare("target_3", 100, r3, 3'000'000'000ULL);
    pool.commit(r3, 3'000'000'000ULL);
    assert(pool.window_count() == 3);

    // Now advance time to 100 seconds (all 3 entries are ancient and pruned from entries_):
    pool.prune(100'000'000'000ULL);
    assert(pool.allocated_bytes() == 0); // bytes pruned to 0!
    assert(pool.window_count() == 0);

    std::cout << "  [OBSERVATION 8C] Allocated bytes after prune: " << pool.allocated_bytes()
              << ", window_count: " << pool.window_count() << "\n";

    // Attempt to admit target_4:
    AnalyticalWindowReservation r4{};
    const auto status = pool.prepare("target_4", 100, r4, 100'000'000'000ULL);
    assert(status == AnalyticalWindowPool::Status::kOk);
    assert(pool.window_count() == 1);
    if (status == AnalyticalWindowPool::Status::kResourceLimit) {
      std::cout << "  ⚠ VULNERABILITY CONFIRMED [ADV-F7-03]: active_targets_ is never pruned. Even with 0 allocated bytes, "
                << "new targets are rejected permanently once max_windows is reached!\n";
    } else {
      std::cout << "  ✔ REMEDIATED [ADV-F7-03]: Expired targets evicted on prune; target_4 admitted successfully.\n";
    }
  }
}

int main() {
  std::cout << "============================================================\n";
  std::cout << " K-ARGUS M2 EMPIRICAL ADVERSARIAL STRESS TEST SUITE (F7)\n";
  std::cout << "============================================================\n";

  test_dag_traversal_scratch_exhaustion();
  test_counterfactual_scratch_exhaustion();
  test_proposal_scratch_exhaustion();
  test_reverse_order_raii_rollback();
  test_out_of_order_cancellations_and_move_semantics();
  test_sustained_stream_throughput_1000_events();
  test_analytical_window_saturation();
  test_adversarial_window_pruning_and_target_leak();

  std::cout << "============================================================\n";
  std::cout << " ALL EMPIRICAL CHALLENGES EXECUTED SUCCESSFULLY.\n";
  std::cout << "============================================================\n";
  return 0;
}
