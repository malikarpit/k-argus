#include "kargus/assess/local_analytical_checkpoint.hpp"
#include "blake3.h"

#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <cstdlib>
#include <new>
#include <stdexcept>

namespace allocation_oracle {
bool tracking{};
std::size_t calls{};
long fail_after{-1};
}
[[gnu::noinline]] void* operator new(std::size_t bytes) {
  if (allocation_oracle::tracking) ++allocation_oracle::calls;
  if (allocation_oracle::fail_after >= 0 && allocation_oracle::fail_after-- == 0) throw std::bad_alloc();
  if (auto* pointer = std::malloc(bytes == 0 ? 1 : bytes)) return pointer;
  throw std::bad_alloc();
}
[[gnu::noinline]] void* operator new[](std::size_t bytes) { return ::operator new(bytes); }
[[gnu::noinline]] void* operator new(std::size_t bytes, const std::nothrow_t&) noexcept {
  try { return ::operator new(bytes); } catch (...) { return nullptr; }
}
[[gnu::noinline]] void* operator new[](std::size_t bytes, const std::nothrow_t&) noexcept {
  try { return ::operator new[](bytes); } catch (...) { return nullptr; }
}
// Keep the custom allocator boundary visible; an inlined free otherwise causes
// GCC to diagnose its own replacement-new call as a mismatched allocator.
[[gnu::noinline]] void operator delete(void* pointer) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete[](void* pointer) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete[](void* pointer, std::size_t) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete(void* pointer, const std::nothrow_t&) noexcept { std::free(pointer); }
[[gnu::noinline]] void operator delete[](void* pointer, const std::nothrow_t&) noexcept { std::free(pointer); }

using Codec = kargus::assess::LocalAnalyticalCheckpoint;
namespace {
struct Buffer {
  std::vector<std::uint8_t> bytes;
  std::size_t position{}, calls{}, fail_at{};
  bool throws{};
};
bool write_buffer(void* raw, std::span<const std::uint8_t> bytes) {
  auto& buffer = *static_cast<Buffer*>(raw);
  if (buffer.fail_at != 0 && ++buffer.calls == buffer.fail_at) {
    if (buffer.throws) throw std::runtime_error("write fault");
    return false;
  }
  buffer.bytes.insert(buffer.bytes.end(), bytes.begin(), bytes.end());
  return true;
}
bool read_buffer(void* raw, std::span<std::uint8_t> bytes) {
  auto& buffer = *static_cast<Buffer*>(raw);
  if (buffer.fail_at != 0 && ++buffer.calls == buffer.fail_at) {
    if (buffer.throws) throw std::runtime_error("read fault");
    return false;
  }
  if (buffer.position > buffer.bytes.size() || bytes.size() > buffer.bytes.size() - buffer.position)
    return false;
  std::copy_n(buffer.bytes.begin() + static_cast<std::ptrdiff_t>(buffer.position), bytes.size(), bytes.begin());
  buffer.position += bytes.size();
  return true;
}
Codec::Config config() {
  Codec::Config result{}; result.boot_id[0] = 0xA5;
  result.encoded_byte_limit = 1 << 16;
  result.window_target_capacity = 4; result.register_capacity = 4;
  return result;
}
const std::string boot = "a5000000-0000-0000-0000-000000000000";
const std::string entity = "proc:v1:" + boot + ":49:100:77:17";
void populate(Codec::WindowMap& windows, Codec::RegisterMap& registers) {
  kargus::assess::EvidenceItemView item;
  item.evidence_id = "fixture-evidence-1"; item.target_entity_id = "cgroup:49";
  item.causal_root_id = entity; item.source_sensor_id = boot;
  item.upstream_input_id = "ebpf-lsm"; item.host_identity = boot;
  item.administrative_domain_id = "default-mesh"; item.signing_key_id = "fixture-key";
  item.occurred_at_ns = 200; item.confidence = 0.75; item.trust_rating = 0.625;
  item.is_malicious_claim = false;
  windows[item.target_entity_id].push_back(item);
  windows["cgroup:50"] = {};
  registers[entity].update(entity, "MALICIOUS", 0.8, 210, "replica-a", 7);
  registers[entity].update(entity, "BENIGN", 0.9, 220, "replica-b", 9);
  registers["empty-register"] = {};
}
Buffer snapshot(const Codec::WindowMap& windows, const Codec::RegisterMap& registers) {
  Buffer buffer; std::uint64_t bytes{};
  assert(Codec::checkpoint_bytes(config(), windows, registers, bytes) == Codec::Status::kOk);
  assert(Codec::write_checkpoint(config(), windows, registers, 300, write_buffer, &buffer) == Codec::Status::kOk);
  assert(buffer.bytes.size() == bytes);
  return buffer;
}
void roundtrip_preserves_every_field_and_contradiction() {
  Codec::WindowMap windows; Codec::RegisterMap registers; populate(windows, registers);
  auto buffer = snapshot(windows, registers);
  Codec::WindowMap restored; Codec::RegisterMap recovered;
  assert(Codec::restore_checkpoint(config(), restored, recovered, read_buffer, &buffer,
                                  buffer.bytes.size(), 400) == Codec::Status::kOk);
  assert(restored.size() == 2 && recovered.size() == 2);
  const auto& before = windows.at("cgroup:49")[0]; const auto& after = restored.at("cgroup:49")[0];
  assert(after.evidence_id == before.evidence_id && after.target_entity_id == before.target_entity_id);
  assert(after.causal_root_id == before.causal_root_id && after.source_sensor_id == before.source_sensor_id);
  assert(after.upstream_input_id == before.upstream_input_id && after.host_identity == before.host_identity);
  assert(after.administrative_domain_id == before.administrative_domain_id && after.signing_key_id == before.signing_key_id);
  assert(after.occurred_at_ns == before.occurred_at_ns && after.confidence == before.confidence);
  assert(after.trust_rating == before.trust_rating && after.is_malicious_claim == before.is_malicious_claim);
  assert(restored.at("cgroup:50").empty() && recovered.at("empty-register").siblings().empty());
  assert(recovered.at(entity).status() == registers.at(entity).status());
  assert(recovered.at(entity).conflict_mass() == registers.at(entity).conflict_mass());
  assert(recovered.at(entity).is_shield_triggered());
  assert(recovered.at(entity).causal_context().detached_dots() == registers.at(entity).causal_context().detached_dots());
  auto rewritten = snapshot(restored, recovered);
  assert(rewritten.bytes == buffer.bytes);
  std::size_t scratch{};
  assert(Codec::sorted_reference_bytes(windows, registers, scratch) == Codec::Status::kOk && scratch > 0);
}
void failures_clear_all_partial_state_and_fresh_control_succeeds() {
  Codec::WindowMap windows; Codec::RegisterMap registers; populate(windows, registers);
  const auto original = snapshot(windows, registers);
  auto rejects = [&](Buffer input, const Codec::Config& profile, std::uint64_t now) {
    Codec::WindowMap target; Codec::RegisterMap state;
    assert(Codec::restore_checkpoint(profile, target, state, read_buffer, &input,
                                    input.bytes.size(), now) != Codec::Status::kOk);
    assert(target.empty() && state.empty());
    auto control = original;
    assert(Codec::restore_checkpoint(config(), target, state, read_buffer, &control,
                                    control.bytes.size(), 400) == Codec::Status::kOk);
  };
  auto corrupt = original; corrupt.bytes.back() ^= 1; rejects(corrupt, config(), 400);
  auto short_input = original; short_input.bytes.pop_back(); rejects(short_input, config(), 400);
  auto trailing = original; trailing.bytes.push_back(0); rejects(trailing, config(), 400);
  auto wrong_boot = config(); wrong_boot.boot_id[0] ^= 1; rejects(original, wrong_boot, 400);
  rejects(original, config(), 250);
  auto capacity = config(); capacity.window_target_capacity = 1; rejects(original, capacity, 400);
  for (const bool throws : {false, true}) {
    auto failure = original; failure.fail_at = 8; failure.throws = throws; rejects(failure, config(), 400);
    Buffer failed_write; failed_write.fail_at = 8; failed_write.throws = throws;
    assert(Codec::write_checkpoint(config(), windows, registers, 300, write_buffer, &failed_write) != Codec::Status::kOk);
    assert(windows.size() == 2 && registers.at(entity).is_shield_triggered());
  }
}
void invalid_sources_and_capacity_refuse_before_writing() {
  Codec::WindowMap windows; Codec::RegisterMap registers; populate(windows, registers);
  const auto original = snapshot(windows, registers);
  auto capacity = config(); capacity.encoded_byte_limit = original.bytes.size() - 1;
  Buffer rejected;
  assert(Codec::write_checkpoint(capacity, windows, registers, 300, write_buffer, &rejected) == Codec::Status::kResourceLimit);
  assert(rejected.bytes.empty());
  windows.at("cgroup:49")[0].target_entity_id = "wrong-target";
  assert(Codec::write_checkpoint(config(), windows, registers, 300, write_buffer, &rejected) == Codec::Status::kInvalid);
  assert(rejected.bytes.empty());
  windows.clear(); registers.clear(); populate(windows, registers);
  windows.at("cgroup:49")[0].occurred_at_ns = 301;
  assert(Codec::write_checkpoint(config(), windows, registers, 300, write_buffer, &rejected) == Codec::Status::kInvalid);
  assert(rejected.bytes.empty());
  windows.at("cgroup:49")[0].occurred_at_ns = 200;
  windows.at("cgroup:49").push_back(windows.at("cgroup:49")[0]);
  assert(Codec::write_checkpoint(config(), windows, registers, 300, write_buffer, &rejected) == Codec::Status::kInvalid);
  assert(rejected.bytes.empty());
}
void put_u64(Buffer& buffer, std::size_t at, std::uint64_t value) {
  assert(at + 8 <= buffer.bytes.size());
  for (std::size_t i = 0; i < 8; ++i) buffer.bytes[at + i] = static_cast<std::uint8_t>(value >> (8 * i));
}
std::uint64_t get_u64(const Buffer& buffer, std::size_t at) {
  assert(at + 8 <= buffer.bytes.size()); std::uint64_t value{};
  for (std::size_t i = 0; i < 8; ++i) value |= std::uint64_t(buffer.bytes[at + i]) << (8 * i);
  return value;
}
void rehash(Buffer& buffer) {
  assert(buffer.bytes.size() >= 32); const auto length = buffer.bytes.size() - 32;
  std::array<std::uint8_t, 32> digest{}; blake3_hasher hasher; blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, buffer.bytes.data(), length); blake3_hasher_finalize(&hasher, digest.data(), digest.size());
  std::copy(digest.begin(), digest.end(), buffer.bytes.begin() + static_cast<std::ptrdiff_t>(length));
}
void checksummed_semantics_and_partial_allocation_failures_are_conservative() {
  Codec::WindowMap windows; Codec::RegisterMap registers; populate(windows, registers);
  const auto original = snapshot(windows, registers);
  auto refuses = [&](Buffer input) {
    rehash(input); Codec::WindowMap target; Codec::RegisterMap state;
    assert(Codec::restore_checkpoint(config(), target, state, read_buffer, &input,
                                    input.bytes.size(), 400) != Codec::Status::kOk);
    assert(target.empty() && state.empty());
    auto control = original;
    assert(Codec::restore_checkpoint(config(), target, state, read_buffer, &control,
                                    control.bytes.size(), 400) == Codec::Status::kOk);
  };
  std::size_t at = 60;
  at += 8 + static_cast<std::size_t>(get_u64(original, at));
  assert(get_u64(original, at) == 1); at += 8;
  const auto first_id = at + 8;
  std::size_t target_field{};
  for (std::size_t field = 0; field < 8; ++field) {
    if (field == 1) target_field = at + 8;
    at += 8 + static_cast<std::size_t>(get_u64(original, at));
  }
  auto future = original; put_u64(future, at, 301); refuses(future);
  auto nan = original; put_u64(nan, at + 8, 0x7ff8000000000000ULL); refuses(nan);
  auto flag = original; flag.bytes[at + 24] = 2; refuses(flag);
  auto scope = original; scope.bytes[target_field] = 'X'; refuses(scope);
  auto version = original; version.bytes[8] = 2; refuses(version);
  auto oversized = original; put_u64(oversized, 60, UINT64_MAX); refuses(oversized);
  auto second = windows.at("cgroup:49")[0]; second.evidence_id = "fixture-evidence-2";
  windows.at("cgroup:49").push_back(second);
  auto duplicate = snapshot(windows, registers);
  const auto second_id = at + 25 + 8;
  std::copy_n(duplicate.bytes.begin() + static_cast<std::ptrdiff_t>(first_id), second.evidence_id.size(),
              duplicate.bytes.begin() + static_cast<std::ptrdiff_t>(second_id));
  refuses(duplicate);
  bool reached_success = false;
  for (long fail_at = 0; fail_at < 256; ++fail_at) {
    auto input = original; Codec::WindowMap target; Codec::RegisterMap state;
    allocation_oracle::fail_after = fail_at;
    const auto status = Codec::restore_checkpoint(config(), target, state, read_buffer, &input,
                                                  input.bytes.size(), 400);
    allocation_oracle::fail_after = -1;
    if (status == Codec::Status::kOk) { reached_success = true; break; }
    assert(status == Codec::Status::kAllocationFailure && target.empty() && state.empty());
  }
  assert(reached_success && registers.at(entity).is_shield_triggered());
}
void combined_impossible_counts_refuse_before_allocating() {
  Codec::WindowMap windows; Codec::RegisterMap registers;
  windows[std::string(16, 'x')] = {};
  auto input = snapshot(windows, registers);
  // Only 32 body bytes remain; four declared rows require at least 64.
  put_u64(input, 44, 2); put_u64(input, 52, 2); rehash(input);
  Codec::WindowMap target; Codec::RegisterMap state;
  allocation_oracle::calls = 0; allocation_oracle::tracking = true;
  const auto status = Codec::restore_checkpoint(config(), target, state, read_buffer, &input,
                                                input.bytes.size(), 400);
  allocation_oracle::tracking = false;
  assert(status != Codec::Status::kOk && target.empty() && state.empty());
  assert(allocation_oracle::calls == 0);
}
}  // namespace
int main() {
  roundtrip_preserves_every_field_and_contradiction();
  failures_clear_all_partial_state_and_fresh_control_succeeds();
  invalid_sources_and_capacity_refuse_before_writing();
  checksummed_semantics_and_partial_allocation_failures_are_conservative();
  combined_impossible_counts_refuse_before_allocating();
  std::cout << "local analytical checkpoint tests: PASS\n";
}
