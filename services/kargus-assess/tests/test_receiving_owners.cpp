#include "kargus/assess/receiving_owners.hpp"

#include <array>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <new>
#include <span>
#include <stdexcept>
#include <algorithm>
#include <filesystem>
#include <unistd.h>
#include <vector>

using kargus::assess::ReceivingOwners;
using kargus::assess::RetainedState;

namespace owner_test_allocation {
bool enabled{};
std::size_t count{};
}

void* operator new(std::size_t size) {
  if (owner_test_allocation::enabled) ++owner_test_allocation::count;
  if (auto* memory = std::malloc(size == 0 ? 1 : size)) return memory;
  throw std::bad_alloc();
}
void* operator new[](std::size_t size) {
  if (owner_test_allocation::enabled) ++owner_test_allocation::count;
  if (auto* memory = std::malloc(size == 0 ? 1 : size)) return memory;
  throw std::bad_alloc();
}
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
  try { return ::operator new(size); } catch (const std::bad_alloc&) { return nullptr; }
}
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
  try { return ::operator new[](size); } catch (const std::bad_alloc&) { return nullptr; }
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete[](void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }
void operator delete[](void* memory, std::size_t) noexcept { std::free(memory); }
void operator delete(void* memory, const std::nothrow_t&) noexcept { std::free(memory); }
void operator delete[](void* memory, const std::nothrow_t&) noexcept { std::free(memory); }

namespace {

RetainedState::Config retained_config() {
  RetainedState::Config config{};
  config.local_boot_id[0] = 0xA5;
  config.lifetime_capacity = 4;
  config.revision_capacity = 8;
  config.resource_capacity = 4;
  config.test_only_allow_zero_index_key = true;
  return config;
}

ReceivingOwners::Config owners_config(std::size_t owners = 8,
                                     std::size_t revision_claims = 4,
                                     std::size_t detached_claims = 4) {
  ReceivingOwners::Config config{};
  config.boot_id[0] = 0xA5;
  config.owner_capacity = owners;
  config.revision_claim_capacity = revision_claims;
  config.detached_claim_capacity = detached_claims;
  config.test_only_allow_zero_index_key = true;
  return config;
}

RetainedState::RevisionRef add_owned_revision(RetainedState& retained,
                                              std::uint32_t pid,
                                              std::uint64_t sequence) {
  RetainedState::Anchor anchor{};
  anchor.host_boot_id[0] = 0xA5;
  anchor.cgroup_id[0] = 0x31;
  anchor.birth_boottime_ns = 100;
  anchor.host_pid = pid;
  anchor.mount_namespace_id = 17;
  RetainedState::ExecInput input{};
  input.anchor = anchor;
  input.resource_key = "/fixture/resource";
  input.observed_boottime_ns = 200 + sequence;
  input.evidence.append_log_offset = 4096 + sequence * 128;
  input.evidence.archive_generation = 3;
  input.evidence.length = 128;
  input.evidence.producer_epoch = 9;
  input.evidence.sequence = sequence;
  input.evidence.digest[0] = static_cast<std::uint8_t>(sequence);
  input.signer_id[0] = 0x51;
  input.archive_reference_owned = true;
  RetainedState::Reservation reservation{};
  assert(retained.prepare_exec(input, input.observed_boottime_ns, reservation) ==
         RetainedState::Status::kOk);
  RetainedState::RevisionRef revision{};
  assert(retained.commit_exec(reservation, revision) == RetainedState::Status::kOk);
  return revision;
}

ReceivingOwners::ClaimInput detached_claim(std::uint64_t sequence) {
  ReceivingOwners::ClaimInput claim{};
  claim.archive.absolute_offset = 8192 + sequence * 256;
  claim.archive.generation = sequence + 1;
  claim.archive.length = 256;
  claim.archive.digest[0] = static_cast<std::uint8_t>(sequence);
  claim.signer_id[0] = 0x61;
  claim.producer_epoch = 7;
  claim.producer_sequence = sequence;
  claim.payload_digest[0] = static_cast<std::uint8_t>(sequence + 10);
  return claim;
}

ReceivingOwners::OwnerId owner_id(std::uint8_t value) {
  ReceivingOwners::OwnerId id{};
  id[0] = value;
  return id;
}

struct VisitCapture {
  std::vector<ReceivingOwners::OwnerView> owners;
};
bool visit_owner(void* context, const ReceivingOwners::OwnerView& owner) noexcept {
  static_cast<VisitCapture*>(context)->owners.push_back(owner);
  return true;
}

bool deny_release(void*, const ReceivingOwners::OwnerView&) noexcept { return false; }
struct ReleaseExpectation {
  ReceivingOwners::OwnerId id{};
  kargus::assess::EvidenceArchive::ArchiveRef archive{};
  ReceivingOwners::OwnerKind kind{ReceivingOwners::OwnerKind::kAssessmentWork};
};
bool exact_release_guard(void* context, const ReceivingOwners::OwnerView& owner) noexcept {
  const auto& expected = *static_cast<ReleaseExpectation*>(context);
  return owner.kind == expected.kind &&
      owner.id == expected.id && owner.claim.archive.absolute_offset ==
          expected.archive.absolute_offset && owner.claim.archive.generation ==
          expected.archive.generation && owner.claim.payload_digest_available;
}

struct CheckpointBuffer {
  std::vector<std::uint8_t> bytes;
  std::size_t position{};
  std::size_t throw_after{std::numeric_limits<std::size_t>::max()};
};
bool checkpoint_write(void* context, std::span<const std::uint8_t> bytes) {
  auto& buffer = *static_cast<CheckpointBuffer*>(context);
  buffer.bytes.insert(buffer.bytes.end(), bytes.begin(), bytes.end());
  return true;
}
bool checkpoint_read(void* context, std::span<std::uint8_t> bytes) {
  auto& buffer = *static_cast<CheckpointBuffer*>(context);
  if (buffer.position + bytes.size() > buffer.throw_after)
    throw std::runtime_error("owner checkpoint read callback failure");
  if (buffer.position > buffer.bytes.size() ||
      bytes.size() > buffer.bytes.size() - buffer.position) return false;
  std::copy_n(buffer.bytes.data() + buffer.position, bytes.size(), bytes.data());
  buffer.position += bytes.size();
  return true;
}

void test_implicit_canonical_owner_identity_tracks_revision_generation() {
  RetainedState retained(retained_config());
  const auto revision = add_owned_revision(retained, 700, 1);
  ReceivingOwners owners(retained, owners_config());
  const auto canonical = ReceivingOwners::canonical_retained_owner_id(
      retained_config().local_boot_id, revision);
  assert(canonical[0] == 'R' && canonical[1] == '1' &&
         canonical[2] == 0 && canonical[3] == 0);
  assert(canonical[20] == static_cast<std::uint8_t>(revision.slot));
  auto next_generation = revision;
  ++next_generation.generation;
  assert(canonical != ReceivingOwners::canonical_retained_owner_id(
                          retained_config().local_boot_id, next_generation));

  VisitCapture capture{};
  capture.owners.reserve(1);
  assert(owners.visit_archive_owners(visit_owner, &capture) ==
         ReceivingOwners::Status::kOk);
  assert(capture.owners.size() == 1);
  assert(capture.owners[0].implicit_canonical);
  assert(capture.owners[0].id == canonical);
  assert(capture.owners[0].claim.revision.has_value());
  assert(capture.owners[0].claim.revision->generation == revision.generation);
  assert(!capture.owners[0].claim.payload_digest_available);
}

void test_named_claim_interning_and_changed_claim_conflict() {
  RetainedState retained(retained_config());
  ReceivingOwners owners(retained, owners_config());
  auto claim = detached_claim(2);
  ReceivingOwners::Reservation reservation{};
  ReceivingOwners::OwnerHandle first{};
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kConflict,
                                owner_id(1), claim, reservation) ==
         ReceivingOwners::Status::kOk);
  assert(owners.commit_acquire(reservation, first) == ReceivingOwners::Status::kOk);
  ReceivingOwners::OwnerHandle second{};
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kDependency,
                                owner_id(2), claim, reservation) ==
         ReceivingOwners::Status::kOk);
  assert(owners.commit_acquire(reservation, second) == ReceivingOwners::Status::kOk);
  assert(owners.live_owners() == 2 && owners.live_claims() == 1);

  claim.payload_digest[0] ^= 0x80;
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kConflict,
                                owner_id(1), claim, reservation) ==
         ReceivingOwners::Status::kConflict);
}

void test_release_guard_and_capacity_refusal_preserve_ownership() {
  RetainedState retained(retained_config());
  ReceivingOwners owners(retained, owners_config(1, 1, 1));
  auto claim = detached_claim(4);
  ReceivingOwners::Reservation reservation{};
  ReceivingOwners::OwnerHandle handle{};
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
                                owner_id(4), claim, reservation) ==
         ReceivingOwners::Status::kOk);
  owner_test_allocation::count = 0;
  owner_test_allocation::enabled = true;
  const auto commit_status = owners.commit_acquire(reservation, handle);
  owner_test_allocation::enabled = false;
  assert(commit_status == ReceivingOwners::Status::kOk);
  assert(owner_test_allocation::count == 0);

  auto second_claim = detached_claim(5);
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
                                owner_id(5), second_claim, reservation) ==
         ReceivingOwners::Status::kResourceLimit);
  assert(owners.live_owners() == 1 && owners.live_claims() == 1);

  assert(owners.prepare_release(handle, deny_release, nullptr, reservation) ==
         ReceivingOwners::Status::kPinned);
  assert(owners.live_owners() == 1 && owners.live_claims() == 1);
  ReleaseExpectation expected_release{owner_id(4), claim.archive};
  assert(owners.prepare_release(handle, exact_release_guard,
                                &expected_release, reservation) ==
         ReceivingOwners::Status::kOk);
  assert(owners.commit_release(reservation) == ReceivingOwners::Status::kOk);
  assert(owners.live_owners() == 0 && owners.live_claims() == 0);
  ReceivingOwners::OwnerView stale_view{};
  assert(owners.resolve(handle, stale_view) == ReceivingOwners::Status::kStaleReference);
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
                                owner_id(5), second_claim, reservation) ==
         ReceivingOwners::Status::kOk);
  ReceivingOwners::OwnerHandle replacement{};
  assert(owners.commit_acquire(reservation, replacement) == ReceivingOwners::Status::kOk);
  assert(replacement.slot == handle.slot && replacement.generation != handle.generation);
  assert(owners.resolve(handle, stale_view) == ReceivingOwners::Status::kStaleReference);
  assert(owners.live_owners() == 1 && owners.live_claims() == 1);
}

void test_stale_instance_handle_refused_after_owner_replacement() {
  RetainedState retained(retained_config());
  ReceivingOwners::OwnerHandle handle{};
  {
    ReceivingOwners first(retained, owners_config());
    ReceivingOwners::Reservation reservation{};
    assert(first.prepare_acquire(ReceivingOwners::OwnerKind::kProposalProof,
                                 owner_id(9), detached_claim(9), reservation) ==
           ReceivingOwners::Status::kOk);
    assert(first.commit_acquire(reservation, handle) == ReceivingOwners::Status::kOk);
    ReceivingOwners replacement(retained, owners_config());
    ReceivingOwners::OwnerView view{};
    assert(replacement.resolve(handle, view) == ReceivingOwners::Status::kStaleReference);
  }
}

void test_owner_checkpoint_round_trip_preserves_named_claim() {
  RetainedState retained(retained_config());
  CheckpointBuffer buffer{};
  ReceivingOwners::OwnerHandle original{};
  {
    ReceivingOwners owners(retained, owners_config());
    ReceivingOwners::Reservation reservation{};
    assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kDependency,
                                 owner_id(11), detached_claim(11), reservation) ==
           ReceivingOwners::Status::kOk);
    assert(owners.commit_acquire(reservation, original) == ReceivingOwners::Status::kOk);
    assert(owners.write_checkpoint(checkpoint_write, &buffer) ==
           ReceivingOwners::Status::kOk);
    assert(buffer.bytes.size() == owners.checkpoint_bytes());
  }
  ReceivingOwners restored(retained, owners_config());
  assert(restored.restore_checkpoint(checkpoint_read, &buffer) ==
         ReceivingOwners::Status::kOk);
  assert(restored.live_owners() == 1 && restored.live_claims() == 1);
  // A process-local handle from before restore cannot alias the restored slot.
  ReceivingOwners::OwnerView view{};
  assert(restored.resolve(original, view) == ReceivingOwners::Status::kStaleReference);
  VisitCapture capture{};
  capture.owners.reserve(1);
  assert(restored.visit_named(visit_owner, &capture) == ReceivingOwners::Status::kOk);
  assert(capture.owners.size() == 1);
  assert(capture.owners[0].id == owner_id(11));
  assert(capture.owners[0].claim.payload_digest == detached_claim(11).payload_digest);
}

void test_stable_named_owner_lookup_after_restore() {
  RetainedState retained(retained_config());
  CheckpointBuffer checkpoint{};
  ReceivingOwners::OwnerHandle old_handle{};
  auto claim = detached_claim(11);
  {
    ReceivingOwners original(retained, owners_config());
    ReceivingOwners::Reservation pending{};
    assert(original.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
        owner_id(11), claim, pending) == ReceivingOwners::Status::kOk);
    ReceivingOwners::OwnerView view{};
    assert(original.find_named(ReceivingOwners::OwnerKind::kAssessmentWork, owner_id(11), view) ==
        ReceivingOwners::Status::kIncomplete);
    assert(original.commit_acquire(pending, old_handle) == ReceivingOwners::Status::kOk);
    assert(original.prepare_acquire(ReceivingOwners::OwnerKind::kConflict,
        owner_id(11), claim, pending) == ReceivingOwners::Status::kOk);
    ReceivingOwners::OwnerHandle conflict{};
    assert(original.commit_acquire(pending, conflict) == ReceivingOwners::Status::kOk);
    assert(original.write_checkpoint(checkpoint_write, &checkpoint) == ReceivingOwners::Status::kOk);
  }
  ReceivingOwners restored(retained, owners_config());
  assert(restored.restore_checkpoint(checkpoint_read, &checkpoint) == ReceivingOwners::Status::kOk);
  ReceivingOwners::OwnerView view{};
  assert(restored.resolve(old_handle, view) == ReceivingOwners::Status::kStaleReference);
  owner_test_allocation::count = 0; owner_test_allocation::enabled = true;
  const auto found = restored.find_named(ReceivingOwners::OwnerKind::kAssessmentWork, owner_id(11), view);
  owner_test_allocation::enabled = false;
  assert(found == ReceivingOwners::Status::kOk && owner_test_allocation::count == 0);
  assert(view.id == owner_id(11) && view.kind == ReceivingOwners::OwnerKind::kAssessmentWork);
  assert(view.handle.instance != old_handle.instance && view.handle.generation == old_handle.generation);
  assert(view.claim.archive.absolute_offset == claim.archive.absolute_offset &&
      view.claim.archive.generation == claim.archive.generation &&
      view.claim.archive.length == claim.archive.length && view.claim.archive.digest == claim.archive.digest &&
      view.claim.signer_id == claim.signer_id && view.claim.producer_epoch == claim.producer_epoch &&
      view.claim.producer_sequence == claim.producer_sequence && view.claim.payload_digest == claim.payload_digest);
  ReceivingOwners::OwnerView conflict{};
  assert(restored.find_named(ReceivingOwners::OwnerKind::kConflict, owner_id(11), conflict) == ReceivingOwners::Status::kOk);
  assert(conflict.handle.slot != view.handle.slot && restored.live_owners() == 2);
  assert(restored.find_named(ReceivingOwners::OwnerKind::kProposalProof, owner_id(11), conflict) == ReceivingOwners::Status::kNotFound);
  assert(restored.find_named(ReceivingOwners::OwnerKind::kNone, owner_id(11), conflict) == ReceivingOwners::Status::kInvalid);
  assert(restored.find_named(ReceivingOwners::OwnerKind::kAssessmentWork, {}, conflict) == ReceivingOwners::Status::kInvalid);
  assert(restored.live_owners() == 2 && restored.live_claims() == 1);
}

void test_expected_archive_pins_include_implicit_and_named_owners() {
  RetainedState retained(retained_config());
  const auto revision_ref = add_owned_revision(retained, 712, 12);
  RetainedState::RevisionView revision{};
  assert(retained.resolve(revision_ref, revision) == RetainedState::Status::kOk);
  ReceivingOwners owners(retained, owners_config());
  ReceivingOwners::ClaimInput claim{};
  claim.archive.absolute_offset = revision.evidence.append_log_offset;
  claim.archive.generation = revision.evidence.archive_generation;
  claim.archive.length = revision.evidence.length;
  claim.archive.digest = revision.evidence.digest;
  claim.revision = revision_ref;
  claim.signer_id = revision.signer_id;
  claim.producer_epoch = revision.evidence.producer_epoch;
  claim.producer_sequence = revision.evidence.sequence;
  claim.payload_digest[0] = 0xA1;
  ReceivingOwners::ClaimInput detached{};
  detached.archive = claim.archive;
  detached.signer_id = claim.signer_id;
  detached.producer_epoch = claim.producer_epoch;
  detached.producer_sequence = claim.producer_sequence;
  detached.payload_digest = claim.payload_digest;
  ReceivingOwners::Reservation reservation{};
  ReceivingOwners::OwnerHandle detached_handle{};
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
                                owner_id(12), detached, reservation) ==
         ReceivingOwners::Status::kOk);
  assert(owners.commit_acquire(reservation, detached_handle) == ReceivingOwners::Status::kOk);
  ReceivingOwners::OwnerHandle revision_handle{};
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kProposalProof,
                                owner_id(14), claim, reservation) ==
         ReceivingOwners::Status::kOk);
  assert(owners.commit_acquire(reservation, revision_handle) == ReceivingOwners::Status::kOk);
  assert(owners.live_claims() == 2 && owners.live_owners() == 2);
  std::uint32_t pins{};
  assert(owners.expected_pin_count(claim.archive, pins) == ReceivingOwners::Status::kOk);
  assert(pins == 3);

  CheckpointBuffer checkpoint{};
  assert(owners.write_checkpoint(checkpoint_write, &checkpoint) == ReceivingOwners::Status::kOk);
  ReceivingOwners restored(retained, owners_config());
  assert(restored.restore_checkpoint(checkpoint_read, &checkpoint) == ReceivingOwners::Status::kOk);
  assert(restored.live_owners() == 2 && restored.live_claims() == 2);
  assert(restored.expected_pin_count(claim.archive, pins) == ReceivingOwners::Status::kOk);
  assert(pins == 3);

  auto changed = detached;
  changed.signer_id[0] ^= 0x22;
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kDependency,
                                owner_id(16), changed, reservation) ==
         ReceivingOwners::Status::kConflict);
  changed = detached;
  ++changed.producer_epoch;
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kDependency,
                                owner_id(17), changed, reservation) ==
         ReceivingOwners::Status::kConflict);
  changed = claim;
  changed.payload_digest[0] ^= 0x80;
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kDependency,
                                owner_id(18), changed, reservation) ==
         ReceivingOwners::Status::kConflict);
  assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
                                owner_id(12), claim, reservation) ==
         ReceivingOwners::Status::kConflict);

  ReleaseExpectation detached_expectation{owner_id(12), detached.archive};
  assert(owners.prepare_release(detached_handle, exact_release_guard,
                                &detached_expectation, reservation) ==
         ReceivingOwners::Status::kOk);
  assert(owners.commit_release(reservation) == ReceivingOwners::Status::kOk);
  assert(owners.expected_pin_count(claim.archive, pins) == ReceivingOwners::Status::kOk);
  assert(pins == 2);
  ReleaseExpectation revision_expectation{owner_id(14), claim.archive,
      ReceivingOwners::OwnerKind::kProposalProof};
  assert(owners.prepare_release(revision_handle, exact_release_guard,
                                &revision_expectation, reservation) ==
         ReceivingOwners::Status::kOk);
  assert(owners.commit_release(reservation) == ReceivingOwners::Status::kOk);
  assert(owners.expected_pin_count(claim.archive, pins) == ReceivingOwners::Status::kOk);
  assert(pins == 1);
}

void test_checkpoint_corruption_and_wrong_boot_fail_closed() {
  RetainedState retained(retained_config());
  CheckpointBuffer buffer{};
  {
    ReceivingOwners owners(retained, owners_config());
    ReceivingOwners::Reservation reservation{};
    ReceivingOwners::OwnerHandle handle{};
    assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kConflict,
                                 owner_id(13), detached_claim(13), reservation) ==
           ReceivingOwners::Status::kOk);
    assert(owners.commit_acquire(reservation, handle) == ReceivingOwners::Status::kOk);
    assert(owners.write_checkpoint(checkpoint_write, &buffer) == ReceivingOwners::Status::kOk);
  }
  auto wrong_boot_config = owners_config();
  wrong_boot_config.boot_id[1] = 0x44;
  ReceivingOwners wrong_boot(retained, wrong_boot_config);
  auto wrong_boot_input = buffer;
  assert(wrong_boot.restore_checkpoint(checkpoint_read, &wrong_boot_input) ==
         ReceivingOwners::Status::kWrongBoot);
  assert(wrong_boot.live_owners() == 0 && wrong_boot.live_claims() == 0);

  auto corrupted = buffer;
  corrupted.bytes[100] ^= 0x20;
  corrupted.position = 0;
  ReceivingOwners target(retained, owners_config());
  assert(target.restore_checkpoint(checkpoint_read, &corrupted) ==
         ReceivingOwners::Status::kIncomplete);
  assert(target.live_owners() == 0 && target.live_claims() == 0);
  ReceivingOwners::Reservation fresh{};
  assert(target.prepare_acquire(ReceivingOwners::OwnerKind::kConflict,
                                owner_id(13), detached_claim(13), fresh) ==
         ReceivingOwners::Status::kOk);
  assert(target.cancel(fresh) == ReceivingOwners::Status::kOk);

  CheckpointBuffer throwing = buffer;
  throwing.throw_after = 24;
  ReceivingOwners throwing_target(retained, owners_config());
  assert(throwing_target.restore_checkpoint(checkpoint_read, &throwing) ==
         ReceivingOwners::Status::kIncomplete);
  assert(throwing_target.live_owners() == 0 && throwing_target.live_claims() == 0);
  assert(throwing_target.prepare_acquire(ReceivingOwners::OwnerKind::kConflict,
                                         owner_id(13), detached_claim(13), fresh) ==
         ReceivingOwners::Status::kOk);
  assert(throwing_target.cancel(fresh) == ReceivingOwners::Status::kOk);
}

void test_checkpoint_capacity_mismatch_and_pending_refused() {
  RetainedState retained(retained_config());
  CheckpointBuffer buffer{};
  ReceivingOwners source(retained, owners_config());
  assert(source.write_checkpoint(checkpoint_write, &buffer) == ReceivingOwners::Status::kOk);
  auto smaller_profile = owners_config();
  --smaller_profile.owner_capacity;
  ReceivingOwners mismatch(retained, smaller_profile);
  assert(mismatch.restore_checkpoint(checkpoint_read, &buffer) ==
         ReceivingOwners::Status::kResourceLimit);
  assert(mismatch.live_owners() == 0 && mismatch.live_claims() == 0);

  ReceivingOwners::Reservation pending{};
  assert(source.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,
                                owner_id(15), detached_claim(15), pending) ==
         ReceivingOwners::Status::kOk);
  CheckpointBuffer refused{};
  assert(source.write_checkpoint(checkpoint_write, &refused) ==
         ReceivingOwners::Status::kIncomplete);
  assert(refused.bytes.empty());
  assert(source.cancel(pending) == ReceivingOwners::Status::kOk);
}

void test_owner_allocation_sizing_matches_profile_and_rejects_overflow() {
  auto profile = owners_config(16, 8, 12);
  const auto expected = ReceivingOwners::required_allocation_bytes(profile);
  assert(expected.has_value());
  RetainedState retained(retained_config());
  ReceivingOwners owners(retained, profile);
  assert(owners.allocated_bytes() == *expected);
  profile.owner_capacity = std::numeric_limits<std::size_t>::max();
  assert(!ReceivingOwners::required_allocation_bytes(profile).has_value());
}

void test_archive_reconciliation_refuses_orphan_missing_and_changed_pins() {
  using Archive=kargus::assess::EvidenceArchive;
  const auto prefix=std::filesystem::canonical(std::filesystem::temp_directory_path()).string()+"/kargus-owners.XXXXXX";
  std::vector<char> pattern(prefix.begin(),prefix.end());pattern.push_back('\0');
  const auto* dir=::mkdtemp(pattern.data());assert(dir);
  const auto path=std::string(dir)+"/archive";
  {
    Archive archive({path,1<<20,8,1<<16});assert(archive.status()==Archive::Status::kOk);
    const std::array<std::uint8_t,4> bytes{1,2,3,4};
    Archive::Reservation archive_reservation{};Archive::ArchiveRef reference{};
    assert(archive.prepare(bytes,200,archive_reservation)==Archive::Status::kOk);
    assert(archive.commit(archive_reservation,reference)==Archive::Status::kOk);
    assert(archive.pin(reference)==Archive::Status::kOk);
    RetainedState retained(retained_config());ReceivingOwners owners(retained,owners_config());
    std::size_t scratch{};
    assert(owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kIncomplete);
    auto claim=detached_claim(1);claim.archive=reference;
    ReceivingOwners::Reservation reservation{};ReceivingOwners::OwnerHandle handle{};
    assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kAssessmentWork,owner_id(1),claim,reservation)==ReceivingOwners::Status::kOk);
    assert(owners.commit_acquire(reservation,handle)==ReceivingOwners::Status::kOk);
    assert(owners.reconcile_archive(archive,0,scratch)==ReceivingOwners::Status::kResourceLimit);
    assert(owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kOk);
    assert(scratch>0 && scratch<=4096);
    assert(archive.unpin(reference)==Archive::Status::kOk);
    assert(owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kIncomplete);
    assert(archive.pin(reference)==Archive::Status::kOk);
    ReceivingOwners::OwnerHandle second{};
    assert(owners.prepare_acquire(ReceivingOwners::OwnerKind::kDependency,owner_id(2),claim,reservation)==ReceivingOwners::Status::kOk);
    assert(owners.commit_acquire(reservation,second)==ReceivingOwners::Status::kOk);
    assert(owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kIncomplete);
    assert(archive.pin(reference)==Archive::Status::kOk);
    assert(owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kOk);
    Archive::RecordView view{};assert(archive.inspect(reference,view)==Archive::Status::kOk && view.pins==2);
    assert(archive.prepare(bytes,210,archive_reservation)==Archive::Status::kOk);
    assert(owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kIncomplete);
    assert(archive.cancel(archive_reservation)==Archive::Status::kOk);
    assert(owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kOk);
    assert(archive.unpin(reference)==Archive::Status::kOk);
    assert(archive.unpin(reference)==Archive::Status::kOk);
    assert(archive.reclaim(60'000'000'200ULL,200)==Archive::Status::kOk);
    assert(owners.reconcile_archive(archive,4096,scratch)==ReceivingOwners::Status::kIncomplete);
    assert(owners.live_owners()==2 && owners.live_claims()==1);
  }
  std::filesystem::remove_all(dir);
}

}  // namespace

int main() {
  test_implicit_canonical_owner_identity_tracks_revision_generation();
  test_named_claim_interning_and_changed_claim_conflict();
  test_release_guard_and_capacity_refusal_preserve_ownership();
  test_stale_instance_handle_refused_after_owner_replacement();
  test_owner_checkpoint_round_trip_preserves_named_claim();
  test_stable_named_owner_lookup_after_restore();
  test_expected_archive_pins_include_implicit_and_named_owners();
  test_checkpoint_corruption_and_wrong_boot_fail_closed();
  test_checkpoint_capacity_mismatch_and_pending_refused();
  test_owner_allocation_sizing_matches_profile_and_rejects_overflow();
  test_archive_reconciliation_refuses_orphan_missing_and_changed_pins();
  std::cout << "receiving owners tests: PASS\n";
}
