#include "kargus/assess/retained_state.hpp"
#include "blake3.h"

#include <array>
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <new>
#include <span>
#include <string>
#include <stdexcept>
#include <vector>

using kargus::assess::RetainedState;

namespace retained_test_allocation {
bool count_allocations{};
std::size_t allocations{};
}

void* operator new(std::size_t size) {
  if (retained_test_allocation::count_allocations) ++retained_test_allocation::allocations;
  if (auto* memory = std::malloc(size == 0 ? 1 : size)) return memory;
  throw std::bad_alloc();
}

void* operator new[](std::size_t size) {
  if (retained_test_allocation::count_allocations) ++retained_test_allocation::allocations;
  if (auto* memory = std::malloc(size == 0 ? 1 : size)) return memory;
  throw std::bad_alloc();
}

// The arenas use nothrow array allocation. Keep every allocation family paired
// with this test's matching deallocator, including under AddressSanitizer.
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

RetainedState::Config config(std::size_t lifetimes, std::size_t revisions,
                            std::size_t resources = 8) {
  RetainedState::Config result{};
  result.local_boot_id[0] = 0xA5;
  result.lifetime_capacity = lifetimes;
  result.revision_capacity = revisions;
  result.resource_capacity = resources;
  // The zero key is deterministic test configuration only. Production owners
  // supply a per-instance secret through Config::index_hash_key.
  result.test_only_allow_zero_index_key = true;
  return result;
}

RetainedState::Status prepare(RetainedState& state, const RetainedState::ExecInput& event,
                              RetainedState::Reservation& reservation) {
  return state.prepare_exec(event, event.observed_boottime_ns, reservation);
}

RetainedState::Status mark_exit(RetainedState& state, const RetainedState::Anchor& process,
                                std::uint64_t exit_ns, bool verified) {
  return state.mark_exit(process, exit_ns, exit_ns, verified);
}

RetainedState::Anchor anchor(std::uint32_t pid, std::uint64_t birth = 100) {
  RetainedState::Anchor result{};
  result.host_boot_id[0] = 0xA5;
  result.cgroup_id[0] = 0x30;
  result.birth_boottime_ns = birth;
  result.host_pid = pid;
  result.mount_namespace_id = 7;
  return result;
}

RetainedState::EvidenceRef evidence(std::uint64_t sequence) {
  RetainedState::EvidenceRef result{};
  result.append_log_offset = sequence * 128;
  result.archive_generation = 1;
  result.length = 128;
  result.producer_epoch = 9;
  result.sequence = sequence;
  result.digest[0] = static_cast<std::uint8_t>(sequence);
  result.digest[1] = static_cast<std::uint8_t>(sequence >> 8);
  return result;
}

RetainedState::ExecInput input(const RetainedState::Anchor& process, std::uint64_t sequence,
                               std::uint64_t observed = 200) {
  RetainedState::ExecInput result{};
  result.anchor = process;
  result.resource_key = "/usr/bin/fixture";
  result.observed_boottime_ns = observed;
  result.evidence = evidence(sequence);
  result.signer_id[0] = 0x11;
  return result;
}

std::size_t resource_bucket_for_test(std::string_view resource) {
  std::array<std::uint8_t, BLAKE3_OUT_LEN> digest{};
  blake3_hasher hasher;
  const std::array<std::uint8_t, BLAKE3_KEY_LEN> key{};
  blake3_hasher_init_keyed(&hasher, key.data());
  static constexpr char domain[] = "kargus.retained.resource.v1";
  blake3_hasher_update(&hasher, domain, sizeof(domain));
  std::array<std::uint8_t, 8> length{};
  for (std::size_t i = 0; i < length.size(); ++i)
    length[i] = static_cast<std::uint8_t>(resource.size() >> (i * 8));
  blake3_hasher_update(&hasher, length.data(), length.size());
  blake3_hasher_update(&hasher, resource.data(), resource.size());
  blake3_hasher_finalize(&hasher, digest.data(), digest.size());
  return digest[0];
}

struct CheckpointBuffer {
  std::vector<std::uint8_t> bytes;
  std::size_t position{};
  std::size_t fail_after{std::numeric_limits<std::size_t>::max()};
  std::size_t throw_after{std::numeric_limits<std::size_t>::max()};
};

bool checkpoint_write(void* context, std::span<const std::uint8_t> bytes) {
  auto& buffer = *static_cast<CheckpointBuffer*>(context);
  if (buffer.bytes.size() > buffer.fail_after ||
      bytes.size() > buffer.fail_after - buffer.bytes.size()) return false;
  buffer.bytes.insert(buffer.bytes.end(), bytes.begin(), bytes.end());
  return true;
}

bool checkpoint_read(void* context, std::span<std::uint8_t> bytes) {
  auto& buffer = *static_cast<CheckpointBuffer*>(context);
  if (buffer.position + bytes.size() > buffer.throw_after)
    throw std::runtime_error("checkpoint read callback failure");
  if (buffer.position > buffer.bytes.size() ||
      bytes.size() > buffer.bytes.size() - buffer.position ||
      buffer.position > buffer.fail_after ||
      bytes.size() > buffer.fail_after - buffer.position) return false;
  std::copy_n(buffer.bytes.begin() + static_cast<std::ptrdiff_t>(buffer.position),
              bytes.size(), bytes.begin());
  buffer.position += bytes.size();
  return true;
}

void checkpoint_rehash(CheckpointBuffer& buffer) {
  assert(buffer.bytes.size() >= 32);
  blake3_hasher hasher{};
  blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, buffer.bytes.data(), buffer.bytes.size() - 32);
  blake3_hasher_finalize(&hasher, buffer.bytes.data() + buffer.bytes.size() - 32, 32);
}

void test_reservation_duplicate_and_references() {
  RetainedState state(config(4, 8));
  RetainedState::Reservation reservation{};
  assert(prepare(state, input(anchor(10), 1), reservation) == RetainedState::Status::kOk);
  assert(state.live_lifetimes() == 0 && state.live_revisions() == 0);
  auto bad = reservation;
  ++bad.token;
  RetainedState::RevisionRef ref{};
  assert(state.commit_exec(bad, ref) == RetainedState::Status::kInvalidReservation);
  assert(state.cancel_exec(reservation) == RetainedState::Status::kOk);
  assert(state.live_lifetimes() == 0 && state.live_revisions() == 0);

  assert(prepare(state, input(anchor(10), 1), reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);
  RetainedState::RevisionView view{};
  assert(state.resolve(ref, view) == RetainedState::Status::kOk);
  assert(view.anchor == anchor(10));
  assert(view.signer_id[0] == 0x11);
  assert(view.evidence.append_log_offset == evidence(1).append_log_offset);

  auto conflicting = input(anchor(12), 1);
  conflicting.evidence.digest[7] ^= 0x80;
  assert(prepare(state, conflicting, reservation) == RetainedState::Status::kConflict);
  assert(state.live_lifetimes() == 1 && state.live_revisions() == 1);
  assert(prepare(state, input(anchor(10), 1), reservation) == RetainedState::Status::kDuplicate);
  assert(prepare(state, input(anchor(11), 2, 199), reservation) == RetainedState::Status::kOk);
  assert(state.cancel_exec(reservation) == RetainedState::Status::kOk);
  assert(state.reclaim(199) == 0);
  assert(state.last_reclaim_status() == RetainedState::Status::kClockRollback);
  auto wrong_boot = input(anchor(12), 3);
  wrong_boot.anchor.host_boot_id[1] = 1;
  assert(prepare(state, wrong_boot, reservation) == RetainedState::Status::kWrongBoot);
  auto invalid = input(anchor(13), 3);
  invalid.observed_boottime_ns = 99;
  assert(prepare(state, invalid, reservation) == RetainedState::Status::kInvalidCausality);
}

void test_immutable_revisions_pinning_and_reclaim() {
  RetainedState state(config(2, 4));
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef first{};
  RetainedState::RevisionRef second{};
  const auto process = anchor(20);
  assert(prepare(state, input(process, 21), reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, first) == RetainedState::Status::kOk);
  auto next = input(process, 22, 250);
  next.evidence.append_log_offset += 8;
  assert(prepare(state, next, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, second) == RetainedState::Status::kOk);
  RetainedState::RevisionView old_view{};
  assert(state.resolve(first, old_view) == RetainedState::Status::kOk);
  assert(old_view.evidence.sequence == 21);
  assert(mark_exit(state, process, 260, false) == RetainedState::Status::kIncomplete);
  assert(state.reclaim(260 + RetainedState::kRequiredRetentionNs) == 0);
  assert(state.live_lifetimes() == 1);
  auto wrong_boot = process;
  wrong_boot.host_boot_id[1] = 9;
  assert(mark_exit(state, wrong_boot, 260, true) == RetainedState::Status::kWrongBoot);
  assert(mark_exit(state, process, 240, true) == RetainedState::Status::kInvalidCausality);
  assert(mark_exit(state, process, 260, true) == RetainedState::Status::kOk);
  assert(state.pin(first, RetainedState::PinKind::kConflict) == RetainedState::Status::kOk);
  assert(state.pin(first, RetainedState::PinKind::kDependency) == RetainedState::Status::kOk);
  assert(state.pin(first, RetainedState::PinKind::kProposalProof) == RetainedState::Status::kOk);
  assert(state.reclaim(260 + RetainedState::kRequiredRetentionNs) == 0);
  assert(state.release(first, RetainedState::PinKind::kConflict) == RetainedState::Status::kOk);
  assert(state.release(first, RetainedState::PinKind::kDependency) == RetainedState::Status::kOk);
  assert(state.release(first, RetainedState::PinKind::kProposalProof) == RetainedState::Status::kOk);
  assert(state.reclaim(260 + RetainedState::kRequiredRetentionNs - 1) == 0);
  assert(state.reclaim(260 + RetainedState::kRequiredRetentionNs) == 1);
  assert(state.resolve(first, old_view) == RetainedState::Status::kStaleReference);

  const auto reused_process = anchor(21, 300);
  assert(prepare(state, input(reused_process, 23, 301), reservation) == RetainedState::Status::kOk);
  RetainedState::RevisionRef replacement{};
  assert(state.commit_exec(reservation, replacement) == RetainedState::Status::kOk);
  assert(replacement.slot == first.slot);
  assert(replacement.generation != first.generation);
  assert(state.resolve(first, old_view) == RetainedState::Status::kStaleReference);
  RetainedState::RevisionRef latest{};
  assert(state.latest_revision(reused_process, latest) == RetainedState::Status::kOk);
  assert(latest.slot == replacement.slot && latest.generation == replacement.generation);
  assert(state.latest_revision(process, latest) == RetainedState::Status::kNotFound);
}

void test_exit_reservation_is_transactional_and_latest_revision_is_exact() {
  RetainedState state(config(3, 5));
  const auto process = anchor(25);
  RetainedState::Reservation exec_reservation{};
  RetainedState::RevisionRef revision{};
  assert(state.latest_revision(process, revision) == RetainedState::Status::kNotFound);
  assert(prepare(state, input(process, 25), exec_reservation) == RetainedState::Status::kOk);
  RetainedState::ExitReservation wrong_exit{exec_reservation.token};
  assert(state.commit_exit(wrong_exit) == RetainedState::Status::kInvalidReservation);
  assert(state.cancel_exit(wrong_exit) == RetainedState::Status::kInvalidReservation);
  assert(state.commit_exec(exec_reservation, revision) == RetainedState::Status::kOk);
  const auto allocated = state.allocated_bytes();

  RetainedState::RevisionRef latest{};
  assert(state.latest_revision(process, latest) == RetainedState::Status::kOk);
  assert(latest.slot == revision.slot && latest.generation == revision.generation);
  RetainedState::ExitReservation exit_reservation{};
  assert(state.prepare_exit(process, 260, 260, true, exit_reservation) == RetainedState::Status::kOk);
  assert(exit_reservation.token != 0);
  RetainedState::RevisionView view{};
  assert(state.resolve(revision, view) == RetainedState::Status::kOk);
  assert(state.latest_revision(process, latest) == RetainedState::Status::kResourceLimit);

  RetainedState::Reservation wrong_exec{exit_reservation.token};
  assert(state.commit_exec(wrong_exec, latest) == RetainedState::Status::kInvalidReservation);
  assert(state.cancel_exec(wrong_exec) == RetainedState::Status::kInvalidReservation);
  RetainedState::Reservation blocked_exec{};
  assert(prepare(state, input(process, 26, 270), blocked_exec) == RetainedState::Status::kResourceLimit);
  assert(state.mark_exit(process, 260, 260, true) == RetainedState::Status::kResourceLimit);

  assert(state.cancel_exit(exit_reservation) == RetainedState::Status::kOk);
  assert(state.cancel_exit(exit_reservation) == RetainedState::Status::kInvalidReservation);
  assert(state.commit_exit(exit_reservation) == RetainedState::Status::kInvalidReservation);
  assert(state.allocated_bytes() == allocated);
  assert(state.prepare_exec(input(process, 26, 270), 270, blocked_exec) == RetainedState::Status::kOk);
  assert(state.cancel_exec(blocked_exec) == RetainedState::Status::kOk);

  assert(state.prepare_exit(process, 260, 260, true, exit_reservation) == RetainedState::Status::kOk);
  RetainedState::ExitReservation pending_exit{exit_reservation.token};
  retained_test_allocation::allocations = 0;
  retained_test_allocation::count_allocations = true;
  const auto exit_committed = state.commit_exit(pending_exit);
  retained_test_allocation::count_allocations = false;
  assert(exit_committed == RetainedState::Status::kOk);
  assert(retained_test_allocation::allocations == 0);
  assert(state.commit_exit(exit_reservation) == RetainedState::Status::kInvalidReservation);
  assert(state.allocated_bytes() == allocated);
  assert(state.mark_exit(process, 260, 260, true) == RetainedState::Status::kDuplicate);
  assert(state.mark_exit(process, 261, 261, true) == RetainedState::Status::kInvalidCausality);
  assert(state.prepare_exec(input(process, 27, 270), 270, blocked_exec) == RetainedState::Status::kIncomplete);
  assert(state.latest_revision(process, latest) == RetainedState::Status::kOk);
  assert(latest.generation == revision.generation);
}

void test_lifetime_view_reports_exact_exit_pins_and_missing_revision_without_allocation() {
  RetainedState state(config(3, 4));
  const auto process = anchor(29);
  RetainedState::Reservation exec_reservation{};
  RetainedState::RevisionRef revision{};
  assert(prepare(state, input(process, 29, 200), exec_reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(exec_reservation, revision) == RetainedState::Status::kOk);
  const auto allocated = state.allocated_bytes();

  RetainedState::LifetimeView view{};
  retained_test_allocation::allocations = 0;
  retained_test_allocation::count_allocations = true;
  const auto initial_status = state.inspect_lifetime(process, view);
  retained_test_allocation::count_allocations = false;
  assert(initial_status == RetainedState::Status::kOk);
  assert(retained_test_allocation::allocations == 0 && state.allocated_bytes() == allocated);
  assert(view.anchor == process && view.generation != 0 &&
         view.latest_observed_boottime_ns == 200 && !view.has_verified_exit &&
         view.verified_exit_boottime_ns == 0 && !view.context_incomplete &&
         !view.reclaiming && view.has_latest_revision);
  assert(view.latest_revision.slot == revision.slot &&
         view.latest_revision.generation == revision.generation);

  constexpr std::array pin_kinds{
      RetainedState::PinKind::kConflict, RetainedState::PinKind::kDependency,
      RetainedState::PinKind::kProposalProof};
  for (const auto kind : pin_kinds)
    assert(state.pin(revision, kind) == RetainedState::Status::kOk);
  assert(state.inspect_lifetime(process, view) == RetainedState::Status::kOk);
  for (std::size_t i = 0; i < pin_kinds.size(); ++i) assert(view.pin_counts[i] == 1);
  for (const auto kind : pin_kinds)
    assert(state.release(revision, kind) == RetainedState::Status::kOk);

  assert(state.mark_exit(process, 260, 260, true) == RetainedState::Status::kOk);
  assert(state.inspect_lifetime(process, view) == RetainedState::Status::kOk);
  assert(view.has_verified_exit && view.verified_exit_boottime_ns == 260 &&
         view.has_latest_revision && view.latest_revision.generation == revision.generation);
  for (const auto pin_count : view.pin_counts) assert(pin_count == 0);

  const auto nonexec = anchor(30);
  RetainedState::LifetimeObservation observation{nonexec, 300};
  RetainedState::LifetimeReservation lifetime_reservation{};
  bool incomplete{};
  assert(state.prepare_lifetimes(std::span(&observation, 1), 300, incomplete,
                                 lifetime_reservation) == RetainedState::Status::kOk);
  assert(incomplete);
  assert(state.commit_lifetimes(lifetime_reservation) == RetainedState::Status::kOk);
  assert(state.inspect_lifetime(nonexec, view) == RetainedState::Status::kOk);
  assert(view.context_incomplete && !view.has_latest_revision &&
         view.latest_revision.generation == 0 && !view.has_verified_exit);
  assert(state.inspect_lifetime(anchor(31), view) == RetainedState::Status::kNotFound);
  auto wrong_boot = process;
  wrong_boot.host_boot_id[1] = 1;
  assert(state.inspect_lifetime(wrong_boot, view) == RetainedState::Status::kWrongBoot);
}

void test_checkpoint_round_trip_preserves_slots_pins_clock_and_revision_identity() {
  RetainedState original(config(4, 8, 4));
  const auto process = anchor(32);
  auto first_input = input(process, 32, 200);
  first_input.resource_key = "/bin/first";
  RetainedState::Reservation exec{};
  RetainedState::RevisionRef first{};
  assert(prepare(original, first_input, exec) == RetainedState::Status::kOk);
  assert(original.commit_exec(exec, first) == RetainedState::Status::kOk);
  auto second_input = input(process, 33, 220);
  second_input.resource_key = "/bin/second";
  RetainedState::RevisionRef second{};
  assert(prepare(original, second_input, exec) == RetainedState::Status::kOk);
  assert(original.commit_exec(exec, second) == RetainedState::Status::kOk);
  assert(original.pin(first, RetainedState::PinKind::kConflict) == RetainedState::Status::kOk);
  assert(original.pin(second, RetainedState::PinKind::kDependency) == RetainedState::Status::kOk);
  assert(original.mark_exit(process, 240, 250, true) == RetainedState::Status::kOk);

  const auto child = anchor(33, 230);
  RetainedState::LifetimeObservation fork_pair[]{{process, 240}, {child, 240}};
  RetainedState::LifetimeReservation lifetime_reservation{};
  bool context_incomplete{};
  assert(original.prepare_lifetimes(fork_pair, 250, context_incomplete,
                                   lifetime_reservation) == RetainedState::Status::kIncomplete);
  // The process is already exited, so reserve the verified fork child alone as
  // a non-exec lifetime and preserve its explicit missing-history marker.
  RetainedState::LifetimeObservation nonexec{child, 240};
  assert(original.prepare_lifetimes(std::span(&nonexec, 1), 250, context_incomplete,
                                   lifetime_reservation) == RetainedState::Status::kOk);
  assert(context_incomplete);
  assert(original.commit_lifetimes(lifetime_reservation) == RetainedState::Status::kOk);

  CheckpointBuffer checkpoint{};
  assert(original.write_checkpoint(&checkpoint_write, &checkpoint) == RetainedState::Status::kOk);
  assert(checkpoint.bytes.size() == original.checkpoint_bytes());

  RetainedState restored(config(4, 8, 4));
  assert(restored.restore_checkpoint(&checkpoint_read, &checkpoint) == RetainedState::Status::kOk);
  assert(checkpoint.position == checkpoint.bytes.size());
  assert(restored.live_lifetimes() == original.live_lifetimes() &&
         restored.live_revisions() == original.live_revisions());
  RetainedState::RevisionView view{};
  assert(restored.resolve(first, view) == RetainedState::Status::kOk);
  assert(view.resource_key == "/bin/first" && view.evidence.sequence == 32);
  assert(restored.resolve(second, view) == RetainedState::Status::kOk);
  assert(view.resource_key == "/bin/second" && view.evidence.sequence == 33);
  RetainedState::LifetimeView lifetime{};
  assert(restored.inspect_lifetime(process, lifetime) == RetainedState::Status::kOk);
  assert(lifetime.has_verified_exit && lifetime.verified_exit_boottime_ns == 240 &&
         lifetime.latest_revision.generation == second.generation &&
         lifetime.pin_counts[static_cast<std::size_t>(RetainedState::PinKind::kConflict)] == 1 &&
         lifetime.pin_counts[static_cast<std::size_t>(RetainedState::PinKind::kDependency)] == 1);
  assert(restored.inspect_lifetime(child, lifetime) == RetainedState::Status::kOk);
  assert(lifetime.context_incomplete && !lifetime.has_latest_revision);

  CheckpointBuffer rewritten{};
  assert(restored.write_checkpoint(&checkpoint_write, &rewritten) == RetainedState::Status::kOk);
  assert(rewritten.bytes == checkpoint.bytes);
  assert(restored.release(first, RetainedState::PinKind::kConflict) == RetainedState::Status::kOk);
  assert(restored.release(second, RetainedState::PinKind::kDependency) == RetainedState::Status::kOk);
  const auto reclaimed_at = 240 + RetainedState::kRequiredRetentionNs;
  while (restored.live_lifetimes() > 1) (void)restored.reclaim(reclaimed_at);
  assert(restored.live_lifetimes() == 1 && restored.live_revisions() == 0);
  assert(restored.resolve(first, view) == RetainedState::Status::kStaleReference);
  RetainedState::Reservation replacement_reservation{};
  RetainedState::RevisionRef replacement{};
  const auto replacement_anchor = anchor(32, reclaimed_at + 1);
  assert(prepare(restored, input(replacement_anchor, 34, reclaimed_at + 2),
                 replacement_reservation) == RetainedState::Status::kOk);
  assert(restored.commit_exec(replacement_reservation, replacement) == RetainedState::Status::kOk);
  assert(replacement.generation > second.generation);
  assert(restored.resolve(first, view) == RetainedState::Status::kStaleReference);
}

void test_checkpoint_rejects_corruption_truncation_wrong_boot_capacity_and_pending() {
  RetainedState source(config(2, 4, 2));
  RetainedState::Reservation pending{};
  assert(prepare(source, input(anchor(35), 35), pending) == RetainedState::Status::kOk);
  CheckpointBuffer checkpoint{};
  assert(source.write_checkpoint(&checkpoint_write, &checkpoint) == RetainedState::Status::kIncomplete);
  assert(source.cancel_exec(pending) == RetainedState::Status::kOk);
  assert(prepare(source, input(anchor(35), 35), pending) == RetainedState::Status::kOk);
  RetainedState::RevisionRef revision{};
  assert(source.commit_exec(pending, revision) == RetainedState::Status::kOk);
  assert(source.write_checkpoint(&checkpoint_write, &checkpoint) == RetainedState::Status::kOk);

  auto corrupted = checkpoint;
  corrupted.bytes[corrupted.bytes.size() / 2] ^= 0x40;
  RetainedState corrupt_target(config(2, 4, 2));
  assert(corrupt_target.restore_checkpoint(&checkpoint_read, &corrupted) ==
         RetainedState::Status::kIncomplete);
  assert(corrupt_target.live_lifetimes() == 0 && corrupt_target.live_revisions() == 0);
  assert(prepare(corrupt_target, input(anchor(36), 36), pending) == RetainedState::Status::kOk);
  assert(corrupt_target.cancel_exec(pending) == RetainedState::Status::kOk);

  auto truncated = checkpoint;
  truncated.bytes.pop_back();
  RetainedState truncated_target(config(2, 4, 2));
  assert(truncated_target.restore_checkpoint(&checkpoint_read, &truncated) ==
         RetainedState::Status::kIncomplete);
  assert(truncated_target.live_lifetimes() == 0 && truncated_target.live_revisions() == 0);

  RetainedState::Config wrong_boot_config = config(2, 4, 2);
  wrong_boot_config.local_boot_id[1] = 0x42;
  RetainedState wrong_boot(wrong_boot_config);
  CheckpointBuffer wrong_boot_stream = checkpoint;
  assert(wrong_boot.restore_checkpoint(&checkpoint_read, &wrong_boot_stream) ==
         RetainedState::Status::kWrongBoot);
  assert(wrong_boot.live_lifetimes() == 0);

  RetainedState wrong_capacity(config(3, 4, 2));
  CheckpointBuffer wrong_capacity_stream = checkpoint;
  assert(wrong_capacity.restore_checkpoint(&checkpoint_read, &wrong_capacity_stream) ==
         RetainedState::Status::kResourceLimit);
  assert(wrong_capacity.live_lifetimes() == 0);

  RetainedState pending_target(config(2, 4, 2));
  assert(prepare(pending_target, input(anchor(37), 37), pending) == RetainedState::Status::kOk);
  CheckpointBuffer pending_stream = checkpoint;
  assert(pending_target.restore_checkpoint(&checkpoint_read, &pending_stream) ==
         RetainedState::Status::kIncomplete);
  assert(pending_target.cancel_exec(pending) == RetainedState::Status::kOk);

  CheckpointBuffer failed_write{};
  failed_write.fail_after = 64;
  assert(source.write_checkpoint(&checkpoint_write, &failed_write) ==
         RetainedState::Status::kIncomplete);
  CheckpointBuffer failed_read = checkpoint;
  failed_read.fail_after = 80;
  RetainedState failed_read_target(config(2, 4, 2));
  assert(failed_read_target.restore_checkpoint(&checkpoint_read, &failed_read) ==
         RetainedState::Status::kIncomplete);
  assert(failed_read_target.live_lifetimes() == 0 && failed_read_target.live_revisions() == 0);
  RetainedState::Reservation fresh{};
  assert(prepare(failed_read_target, input(anchor(38), 38), fresh) == RetainedState::Status::kOk);
  assert(failed_read_target.cancel_exec(fresh) == RetainedState::Status::kOk);

  CheckpointBuffer throwing_read = checkpoint;
  throwing_read.throw_after = 350;
  RetainedState throwing_target(config(2, 4, 2));
  assert(throwing_target.restore_checkpoint(&checkpoint_read, &throwing_read) ==
         RetainedState::Status::kIncomplete);
  assert(throwing_target.live_lifetimes() == 0 && throwing_target.live_revisions() == 0);
  assert(prepare(throwing_target, input(anchor(39), 39), fresh) == RetainedState::Status::kOk);
  assert(throwing_target.cancel_exec(fresh) == RetainedState::Status::kOk);

  CheckpointBuffer valid_digest_bad_stack = checkpoint;
  const std::size_t free_stacks = 189 + 2 * 90 + 4 * 112 + 2 * 519 + 32 * 37;
  const std::size_t revision_stack = free_stacks + 2 * 4;
  assert(valid_digest_bad_stack.bytes[revision_stack + 4] == 1);
  assert(valid_digest_bad_stack.bytes[revision_stack + 5] == 0);
  assert(valid_digest_bad_stack.bytes[revision_stack + 6] == 0);
  assert(valid_digest_bad_stack.bytes[revision_stack + 7] == 0);
  std::copy_n(valid_digest_bad_stack.bytes.begin() +
                  static_cast<std::ptrdiff_t>(revision_stack),
              4, valid_digest_bad_stack.bytes.begin() +
                     static_cast<std::ptrdiff_t>(revision_stack + 4));
  checkpoint_rehash(valid_digest_bad_stack);
  RetainedState semantic_target(config(2, 4, 2));
  assert(semantic_target.restore_checkpoint(&checkpoint_read, &valid_digest_bad_stack) ==
         RetainedState::Status::kIncomplete);
  assert(semantic_target.live_lifetimes() == 0 && semantic_target.live_revisions() == 0);
}

void test_checkpoint_restore_handles_asymmetric_pool_capacities() {
  RetainedState::Config many_lifetimes_config = config(128, 256, 2);
  RetainedState many_lifetimes(many_lifetimes_config);
  for (std::uint64_t i = 1; i <= 8; ++i) {
    RetainedState::Reservation reservation{};
    RetainedState::RevisionRef revision{};
    assert(prepare(many_lifetimes,
                   input(anchor(static_cast<std::uint32_t>(100 + i)), i, 200 + i),
                   reservation) == RetainedState::Status::kOk);
    assert(many_lifetimes.commit_exec(reservation, revision) == RetainedState::Status::kOk);
  }
  CheckpointBuffer lifetime_snapshot{};
  assert(many_lifetimes.write_checkpoint(&checkpoint_write, &lifetime_snapshot) ==
         RetainedState::Status::kOk);
  RetainedState many_lifetimes_restored(many_lifetimes_config);
  assert(many_lifetimes_restored.restore_checkpoint(&checkpoint_read, &lifetime_snapshot) ==
         RetainedState::Status::kOk);
  assert(many_lifetimes_restored.live_lifetimes() == 8 &&
         many_lifetimes_restored.live_revisions() == 8);

  RetainedState::Config many_revisions_config = config(2, 128, 64);
  RetainedState many_revisions(many_revisions_config);
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef revision{};
  assert(prepare(many_revisions, input(anchor(109), 9), reservation) ==
         RetainedState::Status::kOk);
  assert(many_revisions.commit_exec(reservation, revision) == RetainedState::Status::kOk);
  CheckpointBuffer revision_snapshot{};
  assert(many_revisions.write_checkpoint(&checkpoint_write, &revision_snapshot) ==
         RetainedState::Status::kOk);
  RetainedState many_revisions_restored(many_revisions_config);
  assert(many_revisions_restored.restore_checkpoint(&checkpoint_read, &revision_snapshot) ==
         RetainedState::Status::kOk);
  assert(many_revisions_restored.live_lifetimes() == 1 &&
         many_revisions_restored.live_revisions() == 1);
}

void test_required_allocation_bytes_matches_small_and_high_capacity_arenas_without_allocating() {
  auto small_config = config(4, 8, 4);
  const auto allocation_count = retained_test_allocation::allocations;
  retained_test_allocation::count_allocations = true;
  const auto small_required = RetainedState::required_allocation_bytes(small_config);
  auto missing_key = small_config;
  missing_key.test_only_allow_zero_index_key = false;
  const auto missing_key_required = RetainedState::required_allocation_bytes(missing_key);
  auto invalid_capacity = small_config;
  invalid_capacity.resource_capacity = 0;
  const auto invalid_capacity_required =
      RetainedState::required_allocation_bytes(invalid_capacity);
  retained_test_allocation::count_allocations = false;
  assert(retained_test_allocation::allocations == allocation_count);
  assert(small_required.has_value() && !missing_key_required.has_value() &&
         !invalid_capacity_required.has_value());
  RetainedState small(small_config);
  assert(small.allocated_bytes() == *small_required);

  auto high_capacity_config = config(60'001, 60'001, 64);
  const auto high_capacity_required =
      RetainedState::required_allocation_bytes(high_capacity_config);
  assert(high_capacity_required.has_value());
  RetainedState high_capacity(high_capacity_config);
  assert(high_capacity.allocated_bytes() == *high_capacity_required);

  if constexpr (sizeof(std::size_t) == 4) {
    auto overflow_config = small_config;
    overflow_config.lifetime_capacity =
        (static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max()) + 1) / 4;
    assert(!RetainedState::required_allocation_bytes(overflow_config).has_value());
  }
}

void test_exit_preflight_rejects_unverified_unknown_wrong_clock_and_order() {
  RetainedState state(config(2, 3));
  const auto process = anchor(26);
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef revision{};
  assert(prepare(state, input(process, 26, 200), reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, revision) == RetainedState::Status::kOk);
  const auto later_process = anchor(28);
  auto later_event = input(later_process, 28, 250);
  RetainedState::RevisionRef later_revision{};
  assert(prepare(state, later_event, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, later_revision) == RetainedState::Status::kOk);
  RetainedState::ExitReservation exit{};
  assert(state.prepare_exit(process, 260, 260, false, exit) == RetainedState::Status::kIncomplete);
  auto wrong_boot = process;
  wrong_boot.host_boot_id[1] = 1;
  assert(state.prepare_exit(wrong_boot, 260, 260, true, exit) == RetainedState::Status::kWrongBoot);
  assert(state.prepare_exit(anchor(27), 260, 260, true, exit) == RetainedState::Status::kNotFound);
  assert(state.prepare_exit(process, 300, 250, true, exit) == RetainedState::Status::kFutureTimestamp);
  assert(state.prepare_exit(process, 190, 250, true, exit) == RetainedState::Status::kInvalidCausality);
  assert(state.prepare_exit(process, 240, 240, true, exit) == RetainedState::Status::kClockRollback);
  assert(state.live_lifetimes() == 2 && state.live_revisions() == 2);
  assert(state.prepare_exit(process, 260, 260, true, exit) == RetainedState::Status::kOk);
  assert(state.commit_exit(exit) == RetainedState::Status::kOk);
}

void test_more_than_sixty_thousand_lifetimes_and_bounded_accounting() {
  constexpr std::size_t count = 60'001;
  RetainedState state(config(count, count, 2));
  const auto before = state.allocated_bytes();
  assert(before > 0);
  assert(state.allocated_bytes() == before);
  for (std::size_t i = 0; i < count; ++i) {
    auto process = anchor(static_cast<std::uint32_t>(i + 1), 100);
    auto event = input(process, i + 1, 200);
    RetainedState::Reservation reservation{};
    RetainedState::RevisionRef ref{};
    assert(prepare(state, event, reservation) == RetainedState::Status::kOk);
    assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);
    assert(mark_exit(state, process, 200, true) == RetainedState::Status::kOk);
  }
  assert(state.live_lifetimes() == count);
  assert(state.live_revisions() == count);
  for (int i = 0; i < 2; ++i)
    assert(state.reclaim(200 + RetainedState::kRequiredRetentionNs - 1) == 0);
  assert(state.live_lifetimes() == count);
  std::size_t reclaimed = 0;
  while (state.live_lifetimes() != 0)
    reclaimed += state.reclaim(200 + RetainedState::kRequiredRetentionNs);
  assert(reclaimed == count);
  assert(state.live_lifetimes() == 0 && state.live_revisions() == 0);
  assert(state.allocated_bytes() == before);
  std::cout << "retained_state_bytes=" << before << " lifetimes=" << count << '\n';
}

void test_full_width_namespace_signer_scope_and_resource_limit() {
  RetainedState state(config(4, 8, 1));
  auto first_anchor = anchor(31);
  first_anchor.mount_namespace_id = 0x0000000100000007ULL;
  auto second_anchor = first_anchor;
  second_anchor.mount_namespace_id = 0x0000000200000007ULL;
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef first{};
  auto first_input = input(first_anchor, 41);
  assert(prepare(state, first_input, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, first) == RetainedState::Status::kOk);

  auto second_input = input(second_anchor, 41);
  second_input.signer_id[0] = 0x22;
  assert(prepare(state, second_input, reservation) == RetainedState::Status::kOk);
  RetainedState::RevisionRef second{};
  assert(state.commit_exec(reservation, second) == RetainedState::Status::kOk);
  auto third_input = input(anchor(32), 42);
  third_input.resource_key = "/a/different/resource";
  assert(prepare(state, third_input, reservation) == RetainedState::Status::kResourceLimit);
  RetainedState::Config roomy = config(4, 8, 4);
  RetainedState roomy_state(roomy);
  assert(prepare(roomy_state, first_input, reservation) == RetainedState::Status::kOk);
  assert(roomy_state.commit_exec(reservation, first) == RetainedState::Status::kOk);
  assert(prepare(roomy_state, second_input, reservation) == RetainedState::Status::kOk);
  second = {};
  assert(roomy_state.commit_exec(reservation, second) == RetainedState::Status::kOk);
  RetainedState::RevisionView view{};
  assert(roomy_state.resolve(first, view) == RetainedState::Status::kOk);
  assert(view.anchor.mount_namespace_id == 0x0000000100000007ULL);
  assert(roomy_state.resolve(second, view) == RetainedState::Status::kOk);
  assert(view.anchor.mount_namespace_id == 0x0000000200000007ULL);
  assert(view.signer_id[0] == 0x22);
  assert(roomy_state.live_lifetimes() == 2);
}

void test_resource_key_accepts_full_contract_length() {
  RetainedState state(config(2, 2, 1));
  std::array<char, RetainedState::kMaxResourceBytes> path{};
  path.fill('x');
  auto event = input(anchor(71), 71);
  event.resource_key = std::string_view(path.data(), path.size());
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef ref{};
  assert(prepare(state, event, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);
  assert(prepare(state, event, reservation) == RetainedState::Status::kDuplicate);
  path.fill('y');
  event.anchor = anchor(72);
  event.evidence = evidence(72);
  event.resource_key = std::string_view(path.data(), path.size());
  assert(prepare(state, event, reservation) == RetainedState::Status::kResourceLimit);
  std::array<char, RetainedState::kMaxResourceBytes + 1> overlong{};
  event.resource_key = std::string_view(overlong.data(), overlong.size());
  assert(prepare(state, event, reservation) == RetainedState::Status::kResourceLimit);
}

void test_each_revision_keeps_its_resource_and_reuses_capacity() {
  RetainedState state(config(2, 4, 2));
  const auto process = anchor(81);
  auto first_input = input(process, 81, 200);
  first_input.resource_key = "/bin/first";
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef first{};
  assert(prepare(state, first_input, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, first) == RetainedState::Status::kOk);

  auto regressed_input = input(process, 800, 199);
  regressed_input.resource_key = "/bin/regressed";
  assert(prepare(state, regressed_input, reservation) == RetainedState::Status::kClockRollback);
  auto second_input = input(process, 82, 250);
  second_input.resource_key = "/bin/second";
  RetainedState::RevisionRef second{};
  assert(prepare(state, second_input, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, second) == RetainedState::Status::kOk);
  RetainedState::RevisionView view{};
  assert(state.resolve(first, view) == RetainedState::Status::kOk);
  assert(view.resource_key == "/bin/first");
  assert(state.resolve(second, view) == RetainedState::Status::kOk);
  assert(view.resource_key == "/bin/second");
  assert(mark_exit(state, process, 260, true) == RetainedState::Status::kOk);
  assert(mark_exit(state, process, 260, true) == RetainedState::Status::kDuplicate);
  assert(mark_exit(state, process, 261, true) == RetainedState::Status::kInvalidCausality);
  assert(state.reclaim(260 + RetainedState::kRequiredRetentionNs) == 1);

  auto third = input(anchor(82, 300), 83, 301);
  third.resource_key = "/bin/third";
  assert(prepare(state, third, reservation) == RetainedState::Status::kOk);
  RetainedState::RevisionRef third_ref{};
  assert(state.commit_exec(reservation, third_ref) == RetainedState::Status::kOk);
  auto fourth = input(anchor(83, 300), 84, 301);
  fourth.resource_key = "/bin/fourth";
  assert(prepare(state, fourth, reservation) == RetainedState::Status::kOk);
  RetainedState::RevisionRef fourth_ref{};
  assert(state.commit_exec(reservation, fourth_ref) == RetainedState::Status::kOk);
}

void test_anchor_hash_ignores_padding_bytes() {
  RetainedState state(config(2, 2));
  auto first_anchor = anchor(91);
  auto second_anchor = anchor(91);
  auto* padding = reinterpret_cast<unsigned char*>(&second_anchor);
  for (std::size_t i = 44; i < 48; ++i) padding[i] = 0xA7;
  assert(first_anchor == second_anchor);
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef ref{};
  assert(prepare(state, input(first_anchor, 91), reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);
  auto second_event = input(second_anchor, 92, 250);
  assert(prepare(state, second_event, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);
  assert(state.live_lifetimes() == 1 && state.live_revisions() == 2);
}

void test_future_timestamps_do_not_poison_boottime_watermark() {
  RetainedState state(config(2, 4));
  RetainedState::Reservation reservation{};
  const auto process = anchor(101);
  auto future = input(process, 101, 300);
  assert(state.prepare_exec(future, 250, reservation) == RetainedState::Status::kFutureTimestamp);
  auto valid = input(process, 102, 250);
  RetainedState::RevisionRef ref{};
  assert(prepare(state, valid, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);
  assert(state.mark_exit(process, 300, 250, true) == RetainedState::Status::kFutureTimestamp);
  assert(mark_exit(state, process, 260, true) == RetainedState::Status::kOk);
  assert(state.reclaim(260 + RetainedState::kRequiredRetentionNs) == 1);
}

void test_index_hash_key_must_be_explicit_outside_test_configuration() {
  auto cfg = config(1, 1, 1);
  cfg.test_only_allow_zero_index_key = false;
  bool rejected = false;
  try {
    RetainedState state(cfg);
    (void)state;
  } catch (const std::invalid_argument&) {
    rejected = true;
  }
  assert(rejected);
  cfg.index_hash_key[0] = 0x5A;
  RetainedState keyed(cfg);
  assert(keyed.live_lifetimes() == 0);
}

void test_revision_reclaim_work_is_bounded_for_one_long_lifetime() {
  constexpr std::size_t revisions = 60'001;
  constexpr std::size_t per_call = 256;
  auto cfg = config(1, revisions, 1);
  cfg.reclaim_revision_budget = per_call;
  RetainedState state(cfg);
  const auto process = anchor(102);
  RetainedState::RevisionRef oldest{};
  RetainedState::RevisionRef newest{};
  for (std::size_t i = 0; i < revisions; ++i) {
    auto event = input(process, i + 1, 200 + i);
    RetainedState::Reservation reservation{};
    assert(prepare(state, event, reservation) == RetainedState::Status::kOk);
    assert(state.commit_exec(reservation, newest) == RetainedState::Status::kOk);
    if (i == 0) oldest = newest;
  }
  const auto exit_ns = 200 + revisions;
  assert(mark_exit(state, process, exit_ns, true) == RetainedState::Status::kOk);
  const auto reclaim_at = exit_ns + RetainedState::kRequiredRetentionNs;
  assert(state.reclaim(reclaim_at) == 0);
  assert(state.last_reclaim_revision_work() == per_call);
  assert(state.live_lifetimes() == 1);
  RetainedState::RevisionView view{};
  assert(state.resolve(newest, view) == RetainedState::Status::kStaleReference);
  assert(state.resolve(oldest, view) == RetainedState::Status::kOk);
  RetainedState::RevisionRef latest{};
  assert(state.latest_revision(process, latest) == RetainedState::Status::kIncomplete);
  RetainedState::LifetimeView lifetime_view{};
  assert(state.inspect_lifetime(process, lifetime_view) == RetainedState::Status::kIncomplete);
  assert(lifetime_view.reclaiming && lifetime_view.has_verified_exit &&
         lifetime_view.verified_exit_boottime_ns == exit_ns);
  assert(state.pin(oldest, RetainedState::PinKind::kConflict) == RetainedState::Status::kPinned);

  std::size_t calls = 1;
  while (state.live_lifetimes() != 0) {
    state.reclaim(reclaim_at);
    assert(state.last_reclaim_revision_work() <= per_call);
    assert(++calls < 300);
  }
  assert(calls == (revisions + per_call - 1) / per_call);
  assert(state.live_revisions() == 0);
  assert(state.resolve(oldest, view) == RetainedState::Status::kStaleReference);
}

void test_index_probe_budget_refuses_without_duplicate_aliasing() {
  constexpr std::size_t collision_count = RetainedState::kMaxIndexProbes + 1;
  std::array<std::vector<std::string>, 256> by_bucket{};
  for (std::uint64_t candidate = 0; candidate < 100'000; ++candidate) {
    auto value = std::string("/resource/") + std::to_string(candidate);
    auto& bucket = by_bucket[resource_bucket_for_test(value)];
    bucket.push_back(std::move(value));
    if (bucket.size() == collision_count) {
      auto cfg = config(100, 100, 100);
      RetainedState state(cfg);
      RetainedState::Reservation reservation{};
      RetainedState::RevisionRef ref{};
      for (std::size_t i = 0; i < collision_count - 1; ++i) {
        auto event = input(anchor(static_cast<std::uint32_t>(200 + i)), i + 1);
        event.resource_key = bucket[i];
        assert(prepare(state, event, reservation) == RetainedState::Status::kOk);
        assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);
      }
      auto overflow = input(anchor(299), collision_count);
      overflow.resource_key = bucket.back();
      assert(prepare(state, overflow, reservation) == RetainedState::Status::kResourceLimit);
      assert(state.live_lifetimes() == collision_count - 1);
      return;
    }
  }
  assert(false && "test must find a 65-entry keyed-index collision bucket");
}

void test_lifetime_pair_reservation_is_atomic_and_has_no_fake_revision() {
  RetainedState state(config(1, 2));
  auto parent = anchor(4242, 100);
  auto child = anchor(4343, 150);
  child.cgroup_id[0] = 0x31;
  std::array<RetainedState::LifetimeObservation, 2> pair{{
      {parent, 200}, {child, 200}}};
  RetainedState::LifetimeReservation pair_reservation{};
  bool context_incomplete{};
  assert(state.prepare_lifetimes(pair, 250, context_incomplete, pair_reservation) ==
         RetainedState::Status::kResourceLimit);
  assert(state.live_lifetimes() == 0 && state.live_revisions() == 0);

  const std::array<RetainedState::LifetimeObservation, 1> parent_only{{{parent, 200}}};
  RetainedState::LifetimeReservation reservation{};
  assert(state.prepare_lifetimes(parent_only, 250, context_incomplete, reservation) ==
         RetainedState::Status::kOk);
  assert(context_incomplete && state.live_lifetimes() == 0);
  const auto canceled = reservation;
  assert(state.cancel_lifetimes(canceled) == RetainedState::Status::kOk);
  assert(state.live_lifetimes() == 0 && state.live_revisions() == 0);
  assert(state.commit_lifetimes(canceled) == RetainedState::Status::kInvalidReservation);
  assert(state.prepare_lifetimes(parent_only, 250, context_incomplete, reservation) ==
         RetainedState::Status::kOk);
  assert(state.commit_lifetimes(canceled) == RetainedState::Status::kInvalidReservation);
  assert(state.cancel_lifetimes(canceled) == RetainedState::Status::kInvalidReservation);
  RetainedState::ExitReservation wrong_kind{reservation.token};
  assert(state.commit_exit(wrong_kind) == RetainedState::Status::kInvalidReservation);
  RetainedState::Reservation wrong_exec_kind{reservation.token};
  assert(state.cancel_exec(wrong_exec_kind) == RetainedState::Status::kInvalidReservation);
  RetainedState::RevisionRef wrong_revision{};
  assert(state.commit_exec(wrong_exec_kind, wrong_revision) ==
         RetainedState::Status::kInvalidReservation);
  assert(state.live_lifetimes() == 0);
  retained_test_allocation::allocations = 0;
  retained_test_allocation::count_allocations = true;
  assert(state.commit_lifetimes(reservation) == RetainedState::Status::kOk);
  retained_test_allocation::count_allocations = false;
  assert(retained_test_allocation::allocations == 0);
  assert(state.commit_lifetimes(reservation) == RetainedState::Status::kInvalidReservation);
  assert(state.cancel_lifetimes(reservation) == RetainedState::Status::kInvalidReservation);
  assert(state.live_lifetimes() == 1 && state.live_revisions() == 0);
  RetainedState::RevisionRef latest{};
  assert(state.latest_revision(parent, latest) == RetainedState::Status::kIncomplete);

  auto execution = input(parent, 1, 300);
  RetainedState::Reservation exec_reservation{};
  assert(prepare(state, execution, exec_reservation) == RetainedState::Status::kOk);
  RetainedState::ExitReservation cross_kind{exec_reservation.token};
  assert(state.commit_exit(cross_kind) == RetainedState::Status::kInvalidReservation);
  assert(state.commit_exec(exec_reservation, latest) == RetainedState::Status::kOk);
  assert(state.live_lifetimes() == 1 && state.live_revisions() == 1);
  assert(state.latest_revision(parent, latest) == RetainedState::Status::kOk);
  assert(state.lifetime_context_incomplete(parent, context_incomplete) ==
         RetainedState::Status::kOk && context_incomplete);

  RetainedState exit_state(config(1, 1));
  const std::array<RetainedState::LifetimeObservation, 1> child_only{{{child, 200}}};
  RetainedState::LifetimeReservation child_reservation{};
  assert(exit_state.prepare_lifetimes(child_only, 250, context_incomplete,
                                      child_reservation) == RetainedState::Status::kOk);
  assert(exit_state.commit_lifetimes(child_reservation) == RetainedState::Status::kOk);
  RetainedState::ExitReservation exit_reservation{};
  assert(exit_state.prepare_exit(child, 220, 250, true, exit_reservation) ==
         RetainedState::Status::kOk);
  RetainedState::LifetimeReservation wrong_lifetime_kind{exit_reservation.token};
  assert(exit_state.commit_lifetimes(wrong_lifetime_kind) ==
         RetainedState::Status::kInvalidReservation);
  assert(exit_state.cancel_lifetimes(wrong_lifetime_kind) ==
         RetainedState::Status::kInvalidReservation);
  assert(exit_state.commit_exit(exit_reservation) == RetainedState::Status::kOk);
}

struct OwnedRevisionCapture {
  std::vector<RetainedState::OwnedRevisionView> revisions;
  bool release_ok{};
  RetainedState::RevisionRef released_ref{};
  RetainedState::EvidenceRef released_evidence{};
};

bool capture_owned_revision(void* context,
                            const RetainedState::OwnedRevisionView& revision) noexcept {
  static_cast<OwnedRevisionCapture*>(context)->revisions.push_back(revision);
  return true;
}

bool release_owned_revision(void* context, RetainedState::RevisionRef revision,
                            const RetainedState::EvidenceRef& evidence_ref) noexcept {
  auto& capture = *static_cast<OwnedRevisionCapture*>(context);
  capture.released_ref = revision;
  capture.released_evidence = evidence_ref;
  return capture.release_ok;
}

void test_owned_revision_iteration_includes_exact_owned_reference() {
  auto profile = config(2, 4);
  profile.reclaim_revision_budget = 1;
  RetainedState state(profile);
  auto event = input(anchor(501), 3, 200);
  event.archive_reference_owned = true;
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef ref{};
  assert(prepare(state, event, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);

  OwnedRevisionCapture capture{};
  capture.revisions.reserve(1);
  assert(state.visit_owned_revisions(capture_owned_revision, &capture) ==
         RetainedState::Status::kOk);
  assert(capture.revisions.size() == 1);
  assert(capture.revisions[0].ref.slot == ref.slot);
  assert(capture.revisions[0].ref.generation == ref.generation);
  assert(capture.revisions[0].archive_reference_owned);
  assert(!capture.revisions[0].reclaiming);
  assert(capture.revisions[0].revision.evidence.append_log_offset ==
         event.evidence.append_log_offset);
  assert(capture.revisions[0].revision.evidence.archive_generation ==
         event.evidence.archive_generation);

  auto second = input(event.anchor, 4, 210);
  second.archive_reference_owned = true;
  RetainedState::RevisionRef second_ref{};
  assert(prepare(state, second, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, second_ref) == RetainedState::Status::kOk);
  assert(mark_exit(state, event.anchor, 300, true) == RetainedState::Status::kOk);
  capture.release_ok = true;
  assert(state.reclaim_owned(300 + RetainedState::kRequiredRetentionNs,
                            release_owned_revision, &capture) == 0);
  assert(state.live_revisions() == 1);
  assert(capture.released_ref.slot == second_ref.slot &&
         capture.released_ref.generation == second_ref.generation);
  capture.revisions.clear();
  assert(state.visit_owned_revisions(capture_owned_revision, &capture) ==
         RetainedState::Status::kOk);
  assert(capture.revisions.size() == 1 && capture.revisions[0].reclaiming);
  assert(capture.revisions[0].ref.slot == ref.slot &&
         capture.revisions[0].ref.generation == ref.generation);
  assert(capture.revisions[0].revision.evidence.digest == event.evidence.digest);
}

void test_reclaim_owned_passes_exact_revision_and_refusal_preserves_record() {
  RetainedState state(config(2, 4));
  auto event = input(anchor(502), 4, 200);
  event.archive_reference_owned = true;
  RetainedState::Reservation reservation{};
  RetainedState::RevisionRef ref{};
  assert(prepare(state, event, reservation) == RetainedState::Status::kOk);
  assert(state.commit_exec(reservation, ref) == RetainedState::Status::kOk);
  assert(mark_exit(state, event.anchor, 300, true) == RetainedState::Status::kOk);

  OwnedRevisionCapture capture{};
  capture.revisions.reserve(1);
  const auto eligible_now = 300 + RetainedState::kRequiredRetentionNs;
  assert(state.reclaim_owned(eligible_now, release_owned_revision, &capture) == 0);
  assert(state.last_reclaim_status() == RetainedState::Status::kIncomplete);
  assert(capture.released_ref.slot == ref.slot &&
         capture.released_ref.generation == ref.generation);
  assert(capture.released_evidence.append_log_offset == event.evidence.append_log_offset);
  assert(capture.released_evidence.archive_generation == event.evidence.archive_generation);
  assert(capture.released_evidence.length == event.evidence.length);
  assert(capture.released_evidence.reserved == event.evidence.reserved);
  assert(capture.released_evidence.producer_epoch == event.evidence.producer_epoch);
  assert(capture.released_evidence.sequence == event.evidence.sequence);
  assert(capture.released_evidence.digest == event.evidence.digest);
  assert(state.live_revisions() == 1);

  capture.release_ok = true;
  assert(state.reclaim_owned(eligible_now, release_owned_revision, &capture) == 1);
  assert(state.live_revisions() == 0);
  assert(state.live_lifetimes() == 0);
  assert(capture.released_ref.slot == ref.slot &&
         capture.released_ref.generation == ref.generation);
}

}  // namespace

int main(int argc, char** argv) {
  const std::pair<const char*, void(*)()> cases[] = {
    {"test_reservation_duplicate_and_references", test_reservation_duplicate_and_references},
    {"test_immutable_revisions_pinning_and_reclaim", test_immutable_revisions_pinning_and_reclaim},
    {"test_exit_reservation_is_transactional_and_latest_revision_is_exact", test_exit_reservation_is_transactional_and_latest_revision_is_exact},
    {"test_lifetime_view_reports_exact_exit_pins_and_missing_revision_without_allocation", test_lifetime_view_reports_exact_exit_pins_and_missing_revision_without_allocation},
    {"test_checkpoint_round_trip_preserves_slots_pins_clock_and_revision_identity", test_checkpoint_round_trip_preserves_slots_pins_clock_and_revision_identity},
    {"test_checkpoint_rejects_corruption_truncation_wrong_boot_capacity_and_pending", test_checkpoint_rejects_corruption_truncation_wrong_boot_capacity_and_pending},
    {"test_checkpoint_restore_handles_asymmetric_pool_capacities", test_checkpoint_restore_handles_asymmetric_pool_capacities},
    {"test_required_allocation_bytes_matches_small_and_high_capacity_arenas_without_allocating", test_required_allocation_bytes_matches_small_and_high_capacity_arenas_without_allocating},
    {"test_exit_preflight_rejects_unverified_unknown_wrong_clock_and_order", test_exit_preflight_rejects_unverified_unknown_wrong_clock_and_order},
    {"test_more_than_sixty_thousand_lifetimes_and_bounded_accounting", test_more_than_sixty_thousand_lifetimes_and_bounded_accounting},
    {"test_full_width_namespace_signer_scope_and_resource_limit", test_full_width_namespace_signer_scope_and_resource_limit},
    {"test_resource_key_accepts_full_contract_length", test_resource_key_accepts_full_contract_length},
    {"test_each_revision_keeps_its_resource_and_reuses_capacity", test_each_revision_keeps_its_resource_and_reuses_capacity},
    {"test_anchor_hash_ignores_padding_bytes", test_anchor_hash_ignores_padding_bytes},
    {"test_future_timestamps_do_not_poison_boottime_watermark", test_future_timestamps_do_not_poison_boottime_watermark},
    {"test_index_hash_key_must_be_explicit_outside_test_configuration", test_index_hash_key_must_be_explicit_outside_test_configuration},
    {"test_revision_reclaim_work_is_bounded_for_one_long_lifetime", test_revision_reclaim_work_is_bounded_for_one_long_lifetime},
    {"test_index_probe_budget_refuses_without_duplicate_aliasing", test_index_probe_budget_refuses_without_duplicate_aliasing},
    {"test_lifetime_pair_reservation_is_atomic_and_has_no_fake_revision", test_lifetime_pair_reservation_is_atomic_and_has_no_fake_revision},
    {"test_owned_revision_iteration_includes_exact_owned_reference", test_owned_revision_iteration_includes_exact_owned_reference},
    {"test_reclaim_owned_passes_exact_revision_and_refusal_preserves_record", test_reclaim_owned_passes_exact_revision_and_refusal_preserves_record},
  };
  bool ran = false;
  for (const auto& [name, run] : cases) {
    if (argc == 2 && std::string_view(argv[1]) != name) continue;
    std::cerr << "[RETAINED_CASE] " << name << std::endl;
    run();
    ran = true;
  }
  if (!ran || argc > 2) return 2;
  std::cout << "retained state tests: PASS\n";
}
