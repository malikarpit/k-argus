#include "kargus/assess/runtime_receiving.hpp"

#include "blake3.h"

#include <new>
#include <charconv>
#include <limits>
#include <atomic>
#include <cstring>
#include <exception>
#include <string_view>

namespace kargus::assess {
namespace {

constexpr std::array<std::uint8_t, 8> kWorkMagic{'K','A','R','G','W','R','K','1'};
constexpr std::uint64_t kWorkVersion = 1;
constexpr std::size_t kWorkHeaderBytes = 41;
constexpr std::size_t kWorkDigestBytes = 32;
std::atomic<std::uint64_t> g_restore_instance{1};

bool allocate_restore_instance(std::uint64_t& out) noexcept {
  auto next = g_restore_instance.load(std::memory_order_relaxed);
  while (next != 0 && next != std::numeric_limits<std::uint64_t>::max()) {
    if (g_restore_instance.compare_exchange_weak(next, next + 1,
            std::memory_order_relaxed, std::memory_order_relaxed)) {
      out = next;
      return true;
    }
  }
  return false;
}

void put_u64(std::uint8_t* out, std::uint64_t value) {
  for (std::size_t i = 0; i < 8; ++i) out[i] = static_cast<std::uint8_t>(value >> (8 * i));
}
std::uint64_t get_u64(const std::uint8_t* in) {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8; ++i) value |= static_cast<std::uint64_t>(in[i]) << (8 * i);
  return value;
}
void put_u32(std::uint8_t* out, std::uint32_t value) {
  for (std::size_t i = 0; i < 4; ++i) out[i] = static_cast<std::uint8_t>(value >> (8 * i));
}
std::uint32_t get_u32(const std::uint8_t* in) {
  std::uint32_t value = 0;
  for (std::size_t i = 0; i < 4; ++i) value |= static_cast<std::uint32_t>(in[i]) << (8 * i);
  return value;
}

bool add_size(std::uint64_t& total, std::uint64_t amount, std::uint64_t limit) {
  if (amount > limit || total > limit - amount) return false;
  total += amount;
  return true;
}

struct WorkWriter {
  RuntimeReceivingParticipant::WorkCheckpointWrite callback{};
  void* context{};
  blake3_hasher hasher{};
  std::uint64_t total{};
  bool failed{};

  WorkWriter(RuntimeReceivingParticipant::WorkCheckpointWrite cb, void* ctx) : callback(cb), context(ctx) {
    blake3_hasher_init(&hasher);
  }
  bool put(std::span<const std::uint8_t> bytes, bool hash = true) {
    if (failed || !callback) return false;
    bool ok = false;
    try { ok = callback(context, bytes); } catch (...) { ok = false; }
    if (!ok) { failed = true; return false; }
    if (hash) blake3_hasher_update(&hasher, bytes.data(), bytes.size());
    total += bytes.size();
    return true;
  }
  bool u8(std::uint8_t value) { return put({&value, 1}); }
  bool u32(std::uint32_t value) {
    std::array<std::uint8_t, 4> bytes{}; put_u32(bytes.data(), value); return put(bytes);
  }
  bool u64(std::uint64_t value) {
    std::array<std::uint8_t, 8> bytes{}; put_u64(bytes.data(), value); return put(bytes);
  }
  bool string(std::string_view value) {
    if (value.size() > std::numeric_limits<std::uint32_t>::max() || !u32(value.size())) return false;
    return put({reinterpret_cast<const std::uint8_t*>(value.data()), value.size()});
  }
  bool finish() {
    std::array<std::uint8_t, 32> digest{};
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    return put(digest, false);
  }
};

struct WorkReader {
  RuntimeReceivingParticipant::WorkCheckpointRead callback{};
  void* context{};
  blake3_hasher hasher{};
  std::uint64_t remaining{};
  bool failed{};

  WorkReader(RuntimeReceivingParticipant::WorkCheckpointRead cb, void* ctx, std::uint64_t size)
      : callback(cb), context(ctx), remaining(size) { blake3_hasher_init(&hasher); }
  bool get(std::span<std::uint8_t> bytes, bool hash = true) {
    if (failed || !callback || bytes.size() > remaining) return false;
    bool ok = false;
    try { ok = callback(context, bytes); } catch (...) { ok = false; }
    if (!ok) { failed = true; return false; }
    if (hash) blake3_hasher_update(&hasher, bytes.data(), bytes.size());
    remaining -= bytes.size();
    return true;
  }
  bool u8(std::uint8_t& value) { return get({&value, 1}); }
  bool u32(std::uint32_t& value) {
    std::array<std::uint8_t, 4> bytes{};
    if (!get(bytes)) return false;
    value = get_u32(bytes.data()); return true;
  }
  bool u64(std::uint64_t& value) {
    std::array<std::uint8_t, 8> bytes{};
    if (!get(bytes)) return false;
    value = get_u64(bytes.data()); return true;
  }
  bool string(std::string& value, std::uint32_t length) {
    if (length > ProtoDecoder::MAX_FRAME_SIZE || remaining < kWorkDigestBytes ||
        length > remaining - kWorkDigestBytes) return false;
    value.resize(length);
    return get({reinterpret_cast<std::uint8_t*>(value.data()), value.size()});
  }
  bool checksum() {
    std::array<std::uint8_t, 32> expected{};
    if (!get(expected, false) || remaining != 0) return false;
    std::array<std::uint8_t, 32> actual{};
    blake3_hasher_finalize(&hasher, actual.data(), actual.size());
    return actual == expected;
  }
};

std::uint8_t work_modality(const ObservationAssessmentWork& work) {
  return static_cast<std::uint8_t>(work.observation.index());
}

bool work_row_size(const ObservationAssessmentWork& work, std::uint64_t& size) {
  const auto& evidence = work.evidence;
  const auto& identity = work.identity;
  if (work.verified_signer_key_id.size() > ProtoDecoder::MAX_FRAME_SIZE ||
      identity.host_boot_uuid.size() > ProtoDecoder::MAX_FRAME_SIZE ||
      identity.cgroup_uuid.size() > ProtoDecoder::MAX_FRAME_SIZE) return false;
  size = 126 + work.verified_signer_key_id.size() + identity.host_boot_uuid.size() +
      identity.cgroup_uuid.size();
  return evidence.archive_generation != 0 && evidence.length != 0 &&
      work.producer_epoch != 0 && work.producer_sequence != 0 && work.prepared_boottime_ns != 0;
}

bool decode_uuid(std::string_view text, std::array<std::uint8_t, 16>& out) {
  if (text.size() != 36) return false;
  std::size_t at = 0;
  for (std::size_t i = 0; i < text.size();) {
    if (i == 8 || i == 13 || i == 18 || i == 23) { if (text[i++] != '-') return false; continue; }
    auto digit = [](char c) -> int { return c >= '0' && c <= '9' ? c-'0' : c >= 'a' && c <= 'f' ? c-'a'+10 : -1; };
    if (i + 1 >= text.size() || at >= out.size()) return false;
    const int hi = digit(text[i++]); const int lo = digit(text[i++]);
    if (hi < 0 || lo < 0) return false;
    out[at++] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return at == out.size();
}

bool identity_anchor(const ProcessIdentity& identity, RetainedState::Anchor& anchor) {
  if (!decode_uuid(identity.host_boot_uuid, anchor.host_boot_id)) return false;
  std::uint64_t cgroup{};
  const auto parsed = std::from_chars(identity.cgroup_uuid.data(),
      identity.cgroup_uuid.data() + identity.cgroup_uuid.size(), cgroup, 10);
  if (identity.cgroup_uuid.empty() || parsed.ec != std::errc{} ||
      parsed.ptr != identity.cgroup_uuid.data() + identity.cgroup_uuid.size() || cgroup == 0) return false;
  for (std::size_t i = 0; i < sizeof(cgroup); ++i)
    anchor.cgroup_id[i] = static_cast<std::uint8_t>(cgroup >> (8 * i));
  anchor.birth_boottime_ns = identity.birth_boottime_ns;
  anchor.host_pid = identity.host_pid;
  anchor.mount_namespace_id = identity.mount_namespace_id;
  return true;
}

std::array<std::uint8_t, 32> signer_digest(std::string_view key_id) {
  std::array<std::uint8_t, 32> digest{};
  blake3_hasher hasher; blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, key_id.data(), key_id.size());
  blake3_hasher_finalize(&hasher, digest.data(), digest.size());
  return digest;
}

EvidenceArchive::ArchiveRef archive_ref(const RetainedState::EvidenceRef& evidence) {
  return {evidence.append_log_offset, evidence.archive_generation,
          evidence.length, evidence.digest};
}

template <typename Observation>
std::size_t observation_bytes(const Observation& observation) {
  std::size_t bytes = observation.event_id.capacity() + observation.host_boot_uuid.capacity() +
      observation.cgroup_uuid.capacity() + observation.comm.capacity();
  if constexpr (std::is_same_v<Observation, ParsedProcessExec>) {
    bytes += observation.binary_path.capacity() + observation.argv.capacity() * sizeof(std::string) +
        observation.sha256_digest.capacity() + observation.parent_host_boot_uuid.capacity() +
        observation.parent_cgroup_uuid.capacity();
    for (const auto& arg : observation.argv) bytes += arg.capacity();
  } else if constexpr (std::is_same_v<Observation, ParsedSocketConnect>) {
    bytes += observation.remote_ip.capacity() + observation.unix_path.capacity();
  } else if constexpr (std::is_same_v<Observation, ParsedFileOpen>) {
    bytes += observation.file_path.capacity();
  } else {
    bytes += observation.child_host_boot_uuid.capacity() + observation.child_cgroup_uuid.capacity();
  }
  return bytes;
}

AdmissionParticipant::Status preparation_status(ExecProjectionStatus result) {
  switch (result) {
    case ExecProjectionStatus::kAdded:
    case ExecProjectionStatus::kUpdated: return AdmissionParticipant::Status::kOk;
    case ExecProjectionStatus::kResourceLimit: return AdmissionParticipant::Status::kResourceLimit;
    case ExecProjectionStatus::kExited:
    case ExecProjectionStatus::kInvalidCausality:
    case ExecProjectionStatus::kConflict: return AdmissionParticipant::Status::kInvalidCausality;
    case ExecProjectionStatus::kDuplicate: return AdmissionParticipant::Status::kIncomplete;
  }
  return AdmissionParticipant::Status::kUnknown;
}

}  // namespace

std::optional<ObservationStateProfile> parse_observation_state_profile(std::string_view json) {
  if (json.empty() || json.size() > 4096) return std::nullopt;
  constexpr std::array<std::string_view, 6> fields{
      "version", "lifetime_capacity", "revision_capacity", "resource_capacity",
      "archive_bytes", "archive_records"};
  std::array<std::uint64_t, fields.size()> values{};
  std::uint8_t seen{};
  std::size_t position{};
  auto space = [&]() {
    while (position < json.size() && (json[position] == ' ' || json[position] == '\t' ||
           json[position] == '\r' || json[position] == '\n')) ++position;
  };
  auto consume = [&](char expected) {
    space();
    if (position == json.size() || json[position] != expected) return false;
    ++position;
    return true;
  };
  if (!consume('{')) return std::nullopt;
  for (;;) {
    if (!consume('"')) return std::nullopt;
    const auto begin = position;
    while (position < json.size() && json[position] != '"') {
      if (position - begin == 32 || json[position] == '\\' ||
          static_cast<unsigned char>(json[position]) < 0x20) return std::nullopt;
      ++position;
    }
    const auto key = json.substr(begin, position - begin);
    if (!consume('"') || !consume(':')) return std::nullopt;
    std::size_t field{};
    while (field < fields.size() && fields[field] != key) ++field;
    if (field == fields.size() || (seen & (1u << field))) return std::nullopt;
    space();
    const auto number_begin = position;
    while (position < json.size() && json[position] >= '0' && json[position] <= '9') ++position;
    if (number_begin == position ||
        (position - number_begin > 1 && json[number_begin] == '0')) return std::nullopt;
    const auto converted = std::from_chars(json.data() + number_begin,
        json.data() + position, values[field], 10);
    if (converted.ec != std::errc{} || values[field] == 0) return std::nullopt;
    seen |= static_cast<std::uint8_t>(1u << field);
    space();
    if (position < json.size() && json[position] == ',') { ++position; continue; }
    if (!consume('}')) return std::nullopt;
    space();
    if (position != json.size() || seen != 63 || values[0] != 1) return std::nullopt;
    for (const auto i : {1u, 2u, 3u, 5u})
      if (values[i] > std::numeric_limits<std::uint32_t>::max() / 4) return std::nullopt;
    if (values[4] > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
      return std::nullopt;
    // Compute actual fixed pools/free stacks/index capacities before allocation.
    // This sizing-only configuration never constructs a store or hashes data;
    // production boot identity and random index key are supplied at startup.
    RetainedState::Config sizing;
    sizing.local_boot_id[0] = 1;
    sizing.index_hash_key[0] = 1;
    sizing.lifetime_capacity = values[1];
    sizing.revision_capacity = values[2];
    sizing.resource_capacity = values[3];
    const auto retained_bytes = RetainedState::required_allocation_bytes(sizing);
    if (!retained_bytes || *retained_bytes > 32'000'000ULL) return std::nullopt;
    return ObservationStateProfile{static_cast<std::uint32_t>(values[1]),
        static_cast<std::uint32_t>(values[2]), static_cast<std::uint32_t>(values[3]),
        values[4], static_cast<std::uint32_t>(values[5])};
  }
}

RuntimeReceivingParticipant::RuntimeReceivingParticipant(
    CausalDagEngine& graph, EvidenceArchive& archive, RetainedState& retained)
    : graph_(graph), archive_(archive), retained_(retained) {}

RuntimeReceivingParticipant::~RuntimeReceivingParticipant() {
  // Explicitly uncertain acquired ownership also survives cancellation here;
  // only the durable coordinator's recovery can establish its release.
  if (pending_) cancel_exec(Reservation{pending_token_});
  // Finalized work remains unfinished until the coordinator journals its
  // completion and owner release. Destruction is not that proof.
}

AdmissionParticipant::Status RuntimeReceivingParticipant::prepare_observation(
    const VerifiedEvidence& verified, const RetainedState::EvidenceRef& reference,
    std::uint64_t trusted_now, Reservation& out) {
  return prepare_work(verified,reference,trusted_now,out,false);
}
AdmissionParticipant::Status RuntimeReceivingParticipant::prepare_work(
    const VerifiedEvidence& verified, const RetainedState::EvidenceRef& reference,
    std::uint64_t trusted_now, Reservation& out, bool restoring) {
  out = {};
  const auto used=restoring?restore_staged_count_:count_;
  const auto bytes=restoring?restore_staged_bytes_:work_bytes_;
  if (pending_ || restore_active_!=restoring || used == kWorkSlots) return Status::kResourceLimit;
  const auto& evidence = verified.get();
  if (evidence.payload_type != "application/vnd.kargus.local-observation.v2+proto")
    return Status::kIncomplete;
  if (reference.archive_generation == 0 || reference.length == 0 ||
      reference.producer_epoch != evidence.producer_epoch ||
      reference.sequence != evidence.producer_sequence)
    return Status::kInvalidCausality;
  try {
    auto pending = std::make_unique<ObservationAssessmentWork>();
    pending->verified_signer_key_id = evidence.verified_signer_key_id;
    pending->evidence = reference;
    pending->producer_epoch = evidence.producer_epoch;
    pending->producer_sequence = evidence.producer_sequence;
    pending->prepared_boottime_ns = trusted_now;
    pending->context_incomplete = context_incomplete_ || (restoring && restore_context_incomplete_);
    if (evidence.exec_payload) pending->observation = *evidence.exec_payload;
    else if (evidence.connect_payload) pending->observation = *evidence.connect_payload;
    else if (evidence.file_payload) pending->observation = *evidence.file_payload;
    else if (evidence.lifecycle_payload) pending->observation = *evidence.lifecycle_payload;
    else return Status::kIncomplete;
    pending->identity = std::visit([](const auto& event) {
      return ProcessIdentity{event.host_boot_uuid, event.cgroup_uuid,
          event.birth_time_ns, event.host_pid, event.mnt_ns_id};
    }, pending->observation);
    pending->owned_bytes = sizeof(*pending) + pending->verified_signer_key_id.capacity() +
        pending->identity.host_boot_uuid.capacity() + pending->identity.cgroup_uuid.capacity() +
        std::visit([](const auto& observation) { return observation_bytes(observation); },
                   pending->observation);
    if (pending->owned_bytes > kWorkByteCeiling - bytes) return Status::kResourceLimit;

    ExecProjectionStatus prepared;
    if (evidence.exec_payload) {
      const auto& exec = *evidence.exec_payload;
      auto node = ProtoDecoder::to_dag_node(exec);
      node.id = exec.event_id;
      // Only a complete parent anchor can select a parent entity. PID/birth
      // hints remain incomplete and never resolve to the latest reused PID.
      if (exec.has_parent_anchor) {
        const ProcessIdentity parent{exec.parent_host_boot_uuid, exec.parent_cgroup_uuid,
            exec.parent_birth_time_ns, exec.parent_host_pid, exec.parent_mnt_ns_id};
        const auto current_parent = graph_.get_current_exec(parent);
        if (current_parent) node.parent_node_id = current_parent->process_entity_id;
        else node.traversal_uncertainty = true;
      } else if (exec.parent_pid != 0) node.traversal_uncertainty = true;
      const ProcessIdentity identity{exec.host_boot_uuid, exec.cgroup_uuid,
          exec.birth_time_ns, exec.host_pid, exec.mnt_ns_id};
      const auto revision_id = std::string(CausalDagEngine::EXEC_REVISION_ID_PREFIX) + exec.event_id;
      prepared = graph_.prepare_current_exec(identity, node, revision_id,
          exec.observed_time_ns, trusted_now, graph_reservation_);
    } else if (evidence.connect_payload) {
      prepared = graph_.prepare_observation(*evidence.connect_payload, trusted_now, graph_reservation_);
    } else if (evidence.file_payload) {
      prepared = graph_.prepare_observation(*evidence.file_payload, trusted_now, graph_reservation_);
    } else {
      prepared = graph_.prepare_observation(*evidence.lifecycle_payload, trusted_now,
          evidence.lifecycle_payload->is_exit(), graph_reservation_);
    }
    const auto status = preparation_status(prepared);
    if (status != Status::kOk) return status;
    pending_ = std::move(pending);
    pending_token_ = graph_reservation_.token;
    out.token = graph_reservation_.token;
    return Status::kOk;
  } catch (const std::bad_alloc&) {
    if (graph_reservation_.token != 0) graph_.cancel_observation(graph_reservation_);
    graph_reservation_ = {};
    return Status::kResourceLimit;
  }
}

AdmissionParticipant::Status RuntimeReceivingParticipant::commit_observation(
    const VerifiedEvidence& evidence, Reservation reservation, RetainedState::RevisionRef revision) {
  return commit_prepared(evidence,reservation,revision,false);
}
AdmissionParticipant::Status RuntimeReceivingParticipant::commit_observation_preserving_ownership(
    const VerifiedEvidence& evidence, Reservation reservation, RetainedState::RevisionRef revision) {
  return commit_prepared(evidence,reservation,revision,true);
}
AdmissionParticipant::Status RuntimeReceivingParticipant::commit_prepared(
    const VerifiedEvidence& evidence, Reservation reservation, RetainedState::RevisionRef revision, bool preserve) {
  if (pending_owner_uncertain_ || !pending_ || reservation.token == 0 || reservation.token != pending_token_ ||
      evidence->producer_epoch != pending_->producer_epoch ||
      evidence->producer_sequence != pending_->producer_sequence ||
      evidence->verified_signer_key_id != pending_->verified_signer_key_id || count_ == kWorkSlots)
    return Status::kUnknown;
  // The signed bytes have been committed by ReceivingStore. This separate pin
  // belongs to the reserved downstream work, including nonexec observations.
  if (archive_.pin(archive_ref(pending_->evidence)) != EvidenceArchive::Status::kOk) {
    cancel_exec(reservation);
    mark_unknown();
    return Status::kUnknown;
  }
  pending_archive_pin_ = true;
  const auto published = graph_.commit_observation(graph_reservation_);
  if (published != ExecProjectionStatus::kAdded && published != ExecProjectionStatus::kUpdated) {
    if (preserve) (void)preserve_uncertain_ownership(reservation);
    else cancel_exec(reservation);
    mark_unknown();
    return Status::kUnknown;
  }
  pending_->revision = revision;
  pending_->context_incomplete = pending_->context_incomplete || context_incomplete_;
  graph_reservation_ = {};
  return Status::kOk;
}

bool RuntimeReceivingParticipant::finalize_observation(Reservation reservation) noexcept {
  if (pending_owner_uncertain_ || !pending_ || reservation.token == 0 || reservation.token != pending_token_ ||
      graph_reservation_.token != 0 || !pending_archive_pin_ || count_ == kWorkSlots)
    return false;
  // Only ReceivingStore's successful replay commit makes this work assessable.
  work_bytes_ += pending_->owned_bytes;
  work_[(head_ + count_) % kWorkSlots] = std::move(pending_);
  ++count_;
  pending_archive_pin_ = false;
  pending_token_ = 0;
  return true;
}

void RuntimeReceivingParticipant::cancel_exec(Reservation reservation) noexcept {
  if (pending_ && reservation.token != 0 && reservation.token == pending_token_) {
    if (pending_owner_uncertain_) return;
    if (pending_archive_pin_ &&
        archive_.unpin(archive_ref(pending_->evidence)) != EvidenceArchive::Status::kOk)
      context_incomplete_ = true;
    graph_.cancel_observation(graph_reservation_);
    graph_reservation_ = {};
    pending_token_ = 0;
    pending_archive_pin_ = false;
    pending_.reset();
  }
}

bool RuntimeReceivingParticipant::preserve_uncertain_ownership(Reservation reservation) noexcept {
  if (!pending_ || !pending_archive_pin_ || reservation.token == 0 || reservation.token != pending_token_)
    return false;
  pending_owner_uncertain_ = true;
  mark_unknown();
  return true;
}

void RuntimeReceivingParticipant::mark_unknown() noexcept {
  context_incomplete_ = true;
  if (pending_) pending_->context_incomplete = true;
  for (auto& work : work_) if (work) work->context_incomplete = true;
  if (restore_active_) restore_context_incomplete_ = true;
}
const ObservationAssessmentWork* RuntimeReceivingParticipant::next_assessment() const noexcept {
  return count_ == 0 ? nullptr : work_[head_].get();
}
bool RuntimeReceivingParticipant::finish_assessment(bool completed) noexcept {
  if (!completed || count_ == 0) return false;
  const auto& work = work_[head_];
  if (const auto* exit = std::get_if<ParsedLifecycle>(&work->observation);
      exit && exit->is_exit()) {
    // Canonical history and its archive ownership remain retained. A held
    // working dependency simply keeps this redundant projection materialized.
    (void)graph_.retire_archived_exit(work->identity, exit->event_time_ns,
        &RuntimeReceivingParticipant::canonical_exit_history_retained, this);
  }
  if (archive_.unpin(archive_ref(work->evidence)) != EvidenceArchive::Status::kOk) {
    context_incomplete_ = true;
    return false;
  }
  work_bytes_ -= work->owned_bytes;
  work_[head_].reset();
  head_ = (head_ + 1) % kWorkSlots;
  --count_;
  return true;
}
std::size_t RuntimeReceivingParticipant::outstanding_assessments() const noexcept { return count_; }
RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::retire_work_after_owner_release(
    const ObservationAssessmentWork* expected, const RestoreReservation* restored) noexcept {
  if (!expected) return WorkCheckpointStatus::kInvalid;
  if (pending_) return WorkCheckpointStatus::kBusy;
  if (restored && (!restore_active_ || !restored->token || !restored->instance ||
      restored->token != restore_token_ || restored->instance != restore_instance_))
    return WorkCheckpointStatus::kStaleReference;
  if (!restored && restore_active_) return WorkCheckpointStatus::kBusy;
  auto& count = restored ? restore_staged_count_ : count_;
  auto& bytes = restored ? restore_staged_bytes_ : work_bytes_;
  const auto head = restored ? 0 : head_;
  if (count > kWorkSlots || head >= kWorkSlots) return WorkCheckpointStatus::kUnknown;
  if (!count || work_[head].get() != expected) return WorkCheckpointStatus::kStaleReference;
  if (bytes < expected->owned_bytes) return WorkCheckpointStatus::kUnknown;
  bytes -= expected->owned_bytes;
  work_[head].reset();
  if (restored) {
    for (std::size_t i=1;i<count;++i) work_[i-1]=std::move(work_[i]);
  } else head_ = (head_ + 1) % kWorkSlots;
  --count;
  return WorkCheckpointStatus::kOk;
}
std::size_t RuntimeReceivingParticipant::owned_work_bytes() const noexcept { return work_bytes_; }
bool RuntimeReceivingParticipant::context_incomplete() const noexcept { return context_incomplete_; }

RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::work_checkpoint_bytes(std::uint64_t encoded_limit,
                                                    std::uint64_t& bytes) const noexcept {
  bytes = 0;
  if (pending_ || restore_active_) return WorkCheckpointStatus::kBusy;
  if (count_ > kWorkSlots || head_ >= kWorkSlots || encoded_limit < kWorkHeaderBytes + kWorkDigestBytes)
    return WorkCheckpointStatus::kInvalid;
  std::uint64_t total = kWorkHeaderBytes + kWorkDigestBytes;
  for (std::size_t i = 0; i < count_; ++i) {
    const auto& item = work_[(head_ + i) % kWorkSlots];
    if (!item) return WorkCheckpointStatus::kUnknown;
    std::uint64_t row{};
    if (!work_row_size(*item, row)) return WorkCheckpointStatus::kInvalid;
    if (!add_size(total, row, encoded_limit)) return WorkCheckpointStatus::kResourceLimit;
  }
  bytes = total;
  return WorkCheckpointStatus::kOk;
}

RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::write_work_checkpoint(std::uint64_t snapshot_boottime_ns,
    WorkCheckpointWrite callback, void* context, std::uint64_t encoded_limit) const {
  std::uint64_t total{};
  const auto sized = work_checkpoint_bytes(encoded_limit, total);
  if (sized != WorkCheckpointStatus::kOk) return sized;
  if (!callback || snapshot_boottime_ns == 0) return WorkCheckpointStatus::kInvalid;
  for (std::size_t i = 0; i < count_; ++i) {
    const auto& item = work_[(head_ + i) % kWorkSlots];
    if (!item || item->prepared_boottime_ns > snapshot_boottime_ns)
      return WorkCheckpointStatus::kInvalid;
  }
  WorkWriter writer(callback, context);
  if (!writer.put(kWorkMagic) || !writer.u64(kWorkVersion) || !writer.u64(total) ||
      !writer.u64(snapshot_boottime_ns) || !writer.u8(context_incomplete_ ? 1 : 0) ||
      !writer.u64(count_)) return WorkCheckpointStatus::kUnknown;
  for (std::size_t i = 0; i < count_; ++i) {
    const auto& item = *work_[(head_ + i) % kWorkSlots];
    const auto& ev = item.evidence;
    if (!writer.u64(ev.append_log_offset) || !writer.u64(ev.archive_generation) ||
        !writer.u32(ev.length) || !writer.put(ev.digest) ||
        !writer.string(item.verified_signer_key_id) || !writer.u64(item.producer_epoch) ||
        !writer.u64(item.producer_sequence) || !writer.u64(item.prepared_boottime_ns) ||
        !writer.u8(item.context_incomplete ? 1 : 0) || !writer.u8(work_modality(item)) ||
        !writer.string(item.identity.host_boot_uuid) || !writer.string(item.identity.cgroup_uuid) ||
        !writer.u64(item.identity.birth_boottime_ns) || !writer.u32(item.identity.host_pid) ||
        !writer.u64(item.identity.mount_namespace_id) ||
        !writer.u32(item.revision.slot) || !writer.u32(item.revision.reserved) ||
        !writer.u64(item.revision.generation)) return WorkCheckpointStatus::kUnknown;
  }
  if (!writer.finish()) return WorkCheckpointStatus::kUnknown;
  return writer.total == total ? WorkCheckpointStatus::kOk : WorkCheckpointStatus::kUnknown;
}

RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::prepare_work_restore(WorkCheckpointRead callback, void* context,
    std::uint64_t exact_encoded_bytes, std::uint64_t validated_now_boottime_ns,
    std::span<std::uint8_t> frame_scratch, VerifyArchived verifier, void* verifier_context,
    RestoreReservation& out) {
  if (!verifier) { out = {}; return WorkCheckpointStatus::kInvalid; }
  struct Adapter { VerifyArchived verifier; void* context; } adapter{verifier,verifier_context};
  const auto verify = [](void* raw, std::span<const std::uint8_t> bytes, std::string_view,
      std::optional<VerifiedEvidence>& verified) {
    const auto& a = *static_cast<Adapter*>(raw);
    return a.verifier(a.context, bytes, verified);
  };
  return prepare_work_restore(callback,context,exact_encoded_bytes,validated_now_boottime_ns,
      frame_scratch,verify,&adapter,out);
}

RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::prepare_work_restore(WorkCheckpointRead callback, void* context,
    std::uint64_t exact_encoded_bytes, std::uint64_t validated_now_boottime_ns,
    std::span<std::uint8_t> frame_scratch, VerifyArchivedIdentity verifier, void* verifier_context,
    RestoreReservation& out) {
  out = {};
  if (restore_active_ || pending_) return WorkCheckpointStatus::kBusy;
  if (count_ != 0 || head_ != 0 || work_bytes_ != 0 || context_incomplete_)
    return WorkCheckpointStatus::kInvalid;
  if (!callback || !verifier || validated_now_boottime_ns == 0 ||
      frame_scratch.size() < ProtoDecoder::MAX_FRAME_SIZE) return WorkCheckpointStatus::kInvalid;
  if (exact_encoded_bytes < kWorkHeaderBytes + kWorkDigestBytes ||
      exact_encoded_bytes > kWorkByteCeiling) return WorkCheckpointStatus::kResourceLimit;
  if (next_restore_token_ == std::numeric_limits<std::uint64_t>::max())
    return WorkCheckpointStatus::kResourceLimit;
  std::uint64_t instance{};
  if (!allocate_restore_instance(instance)) return WorkCheckpointStatus::kResourceLimit;

  auto clear_staging = [&]() noexcept {
    for (auto& item : work_) item.reset();
    restore_active_ = false;
    restore_context_incomplete_ = false;
    restore_token_ = 0;
    restore_staged_count_ = 0;
    restore_staged_bytes_ = 0;
    restore_instance_ = 0;
  };
  restore_active_ = true;
  restore_context_incomplete_ = false;
  restore_instance_ = instance;
  WorkReader reader(callback, context, exact_encoded_bytes);
  auto fail = [&](WorkCheckpointStatus status) {
    clear_staging();
    return status;
  };

  try {
  std::array<std::uint8_t, 8> magic{};
  std::uint64_t version{}, declared{}, snapshot{}, count{};
  std::uint8_t global_incomplete{};
  if (!reader.get(magic) || magic != kWorkMagic || !reader.u64(version) || version != kWorkVersion ||
      !reader.u64(declared) || declared != exact_encoded_bytes || !reader.u64(snapshot) ||
      snapshot == 0 || snapshot > validated_now_boottime_ns || !reader.u8(global_incomplete) ||
      global_incomplete > 1 || !reader.u64(count) || count > kWorkSlots)
    return fail(WorkCheckpointStatus::kCorrupt);
  if (count > (reader.remaining - kWorkDigestBytes) / 126)
    return fail(WorkCheckpointStatus::kCorrupt);
  restore_context_incomplete_ = global_incomplete != 0;

  std::size_t staged_bytes = 0;
  for (std::uint64_t i = 0; i < count; ++i) {
    auto item = std::make_unique<ObservationAssessmentWork>();
    auto& ev = item->evidence;
    std::uint8_t row_incomplete{}, modality{};
    std::uint32_t signer_length{}, host_length{}, cgroup_length{};
    if (!reader.u64(ev.append_log_offset) || !reader.u64(ev.archive_generation) ||
        !reader.u32(ev.length) || !reader.get(ev.digest) || !reader.u32(signer_length) ||
        signer_length > ProtoDecoder::MAX_FRAME_SIZE ||
        !reader.string(item->verified_signer_key_id, signer_length) ||
        !reader.u64(item->producer_epoch) || !reader.u64(item->producer_sequence) ||
        !reader.u64(item->prepared_boottime_ns) || !reader.u8(row_incomplete) ||
        row_incomplete > 1 || !reader.u8(modality) || modality > 3 ||
        !reader.u32(host_length) || host_length > ProtoDecoder::MAX_FRAME_SIZE ||
        !reader.string(item->identity.host_boot_uuid, host_length) ||
        !reader.u32(cgroup_length) || cgroup_length > ProtoDecoder::MAX_FRAME_SIZE ||
        !reader.string(item->identity.cgroup_uuid, cgroup_length) ||
        !reader.u64(item->identity.birth_boottime_ns) || !reader.u32(item->identity.host_pid) ||
        !reader.u64(item->identity.mount_namespace_id) || !reader.u32(item->revision.slot) ||
        !reader.u32(item->revision.reserved) || !reader.u64(item->revision.generation))
      return fail(WorkCheckpointStatus::kCorrupt);
    ev.producer_epoch = item->producer_epoch;
    ev.sequence = item->producer_sequence;
    if (ev.archive_generation == 0 || ev.length == 0 || ev.length > frame_scratch.size() ||
        item->verified_signer_key_id.empty() || item->producer_epoch == 0 ||
        item->producer_sequence == 0 || item->prepared_boottime_ns == 0 ||
        item->prepared_boottime_ns > snapshot || item->identity.host_pid == 0 ||
        item->identity.birth_boottime_ns == 0)
      return fail(WorkCheckpointStatus::kCorrupt);
    for (std::size_t prior = 0; prior < restore_staged_count_; ++prior) {
      const auto& previous = *work_[prior];
      const bool same_archive = previous.evidence.append_log_offset == ev.append_log_offset &&
          previous.evidence.archive_generation == ev.archive_generation &&
          previous.evidence.length == ev.length && previous.evidence.digest == ev.digest;
      const bool same_stream_item = previous.verified_signer_key_id == item->verified_signer_key_id &&
          previous.producer_epoch == item->producer_epoch &&
          previous.producer_sequence == item->producer_sequence;
      if (same_archive || same_stream_item) return fail(WorkCheckpointStatus::kCorrupt);
    }
    item->context_incomplete = row_incomplete != 0 || restore_context_incomplete_;

    EvidenceArchive::ArchiveRef archived{ev.append_log_offset, ev.archive_generation,
        ev.length, ev.digest};
    EvidenceArchive::RecordView record{};
    if (archive_.inspect(archived, record) != EvidenceArchive::Status::kOk || record.pins == 0 ||
        record.observed_boottime_ns > item->prepared_boottime_ns)
      return fail(WorkCheckpointStatus::kStaleReference);
    std::size_t bytes_read{};
    if (archive_.read_into(archived, frame_scratch, bytes_read) != EvidenceArchive::Status::kOk ||
        bytes_read != ev.length) return fail(WorkCheckpointStatus::kStaleReference);
    std::optional<VerifiedEvidence> verified;
    bool verified_ok = false;
    try { verified_ok = verifier(verifier_context, frame_scratch.first(bytes_read),
        item->verified_signer_key_id, verified); }
    catch (...) { verified_ok = false; }
    if (!verified_ok || !verified ||
        verified->get().payload_type != "application/vnd.kargus.local-observation.v2+proto" ||
        verified->get().verified_signer_key_id != item->verified_signer_key_id ||
        verified->get().producer_epoch != item->producer_epoch ||
        verified->get().producer_sequence != item->producer_sequence)
      return fail(WorkCheckpointStatus::kCorrupt);
    const auto& parsed = verified->get();
    if (modality == 0 && parsed.exec_payload) item->observation = *parsed.exec_payload;
    else if (modality == 1 && parsed.connect_payload) item->observation = *parsed.connect_payload;
    else if (modality == 2 && parsed.file_payload) item->observation = *parsed.file_payload;
    else if (modality == 3 && parsed.lifecycle_payload) item->observation = *parsed.lifecycle_payload;
    else return fail(WorkCheckpointStatus::kCorrupt);
    if (std::visit([](const auto& event) { return event.observed_time_ns; }, item->observation) !=
        record.observed_boottime_ns)
      return fail(WorkCheckpointStatus::kCorrupt);
    const auto derived_identity = std::visit([](const auto& event) {
      return ProcessIdentity{event.host_boot_uuid, event.cgroup_uuid,
          event.birth_time_ns, event.host_pid, event.mnt_ns_id};
    }, item->observation);
    if (derived_identity.host_boot_uuid != item->identity.host_boot_uuid ||
        derived_identity.cgroup_uuid != item->identity.cgroup_uuid ||
        derived_identity.birth_boottime_ns != item->identity.birth_boottime_ns ||
        derived_identity.host_pid != item->identity.host_pid ||
        derived_identity.mount_namespace_id != item->identity.mount_namespace_id)
      return fail(WorkCheckpointStatus::kCorrupt);
    item->identity = derived_identity;
    item->verified_signer_key_id = parsed.verified_signer_key_id;

    const bool is_exec = modality == 0;
    if (is_exec) {
      if (item->revision.reserved != 0) return fail(WorkCheckpointStatus::kCorrupt);
      if (item->revision.generation == 0) return fail(WorkCheckpointStatus::kStaleReference);
      RetainedState::RevisionView revision{};
      if (retained_.resolve(item->revision, revision) != RetainedState::Status::kOk)
        return fail(WorkCheckpointStatus::kStaleReference);
      RetainedState::Anchor anchor{};
      if (!identity_anchor(item->identity, anchor) || revision.anchor != anchor ||
          revision.generation != item->revision.generation ||
          revision.evidence.append_log_offset != ev.append_log_offset ||
          revision.evidence.archive_generation != ev.archive_generation ||
          revision.evidence.length != ev.length || revision.evidence.digest != ev.digest ||
          revision.evidence.producer_epoch != ev.producer_epoch ||
          revision.evidence.sequence != ev.sequence ||
          revision.signer_id != signer_digest(item->verified_signer_key_id))
        return fail(WorkCheckpointStatus::kStaleReference);
    } else if (item->revision.slot != 0 || item->revision.reserved != 0 ||
               item->revision.generation != 0) {
      return fail(WorkCheckpointStatus::kCorrupt);
    }
    item->owned_bytes = sizeof(*item) + item->verified_signer_key_id.capacity() +
        item->identity.host_boot_uuid.capacity() + item->identity.cgroup_uuid.capacity() +
        std::visit([](const auto& observation) { return observation_bytes(observation); }, item->observation);
    if (item->owned_bytes > kWorkByteCeiling - staged_bytes)
      return fail(WorkCheckpointStatus::kResourceLimit);
    staged_bytes += item->owned_bytes;
    work_[static_cast<std::size_t>(i)] = std::move(item);
    restore_staged_count_ = static_cast<std::size_t>(i + 1);
  }
  if (!reader.checksum()) return fail(WorkCheckpointStatus::kCorrupt);
  restore_staged_bytes_ = staged_bytes;
  restore_token_ = next_restore_token_++;
  out = {restore_token_, restore_instance_};
  return WorkCheckpointStatus::kOk;
  } catch (const std::bad_alloc&) {
    return fail(WorkCheckpointStatus::kAllocationFailure);
  } catch (...) {
    return fail(WorkCheckpointStatus::kUnknown);
  }
}

RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::restore_admitted_work(RestoreReservation reservation,
    const VerifiedEvidence& evidence,const RetainedState::EvidenceRef& reference,
    RetainedState::RevisionRef revision,uint64_t original_time,
    const CommittedReleaseProof* released) {
  if(!restore_active_||!reservation.token||reservation.token!=restore_token_||
     !reservation.instance||reservation.instance!=restore_instance_||pending_)
    return WorkCheckpointStatus::kStaleReference;
  EvidenceArchive::RecordView record{};
  const auto ref=archive_ref(reference);
  const bool proved=released&&released->restore_.token==reservation.token&&
      released->restore_.instance==reservation.instance&&
      released->reference_.absolute_offset==ref.absolute_offset&&
      released->reference_.generation==ref.generation&&released->reference_.length==ref.length&&
      released->reference_.digest==ref.digest;
  if((released&&!proved)||archive_.inspect(ref,record)!=EvidenceArchive::Status::kOk||(!record.pins&&!proved))
    return WorkCheckpointStatus::kStaleReference;
  Reservation prepared{};const auto status=prepare_work(evidence,reference,original_time,prepared,true);
  if(status!=Status::kOk)return status==Status::kResourceLimit?WorkCheckpointStatus::kResourceLimit:WorkCheckpointStatus::kCorrupt;
  const auto projected=graph_.commit_observation(graph_reservation_);
  if(projected!=ExecProjectionStatus::kAdded&&projected!=ExecProjectionStatus::kUpdated){
    cancel_exec(prepared);return WorkCheckpointStatus::kUnknown;
  }
  pending_->revision=revision;
  restore_staged_bytes_+=pending_->owned_bytes;
  work_[restore_staged_count_++]=std::move(pending_);
  pending_token_=0;graph_reservation_={};
  return WorkCheckpointStatus::kOk;
}

RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::visit_work(WorkVisitor visitor, void* context,
    const RestoreReservation* prepared) const noexcept {
  if (!visitor) return WorkCheckpointStatus::kInvalid;
  if (pending_) return WorkCheckpointStatus::kBusy;
  if (prepared && (!restore_active_ || prepared->token == 0 || prepared->instance == 0 ||
      prepared->token != restore_token_ || prepared->instance != restore_instance_))
    return WorkCheckpointStatus::kStaleReference;
  if (!prepared && restore_active_) return WorkCheckpointStatus::kBusy;
  const auto count = prepared ? restore_staged_count_ : count_;
  const auto head = prepared ? 0 : head_;
  if (count > kWorkSlots || head >= kWorkSlots) return WorkCheckpointStatus::kUnknown;
  for (std::size_t i = 0; i < count; ++i) {
    const auto& item = work_[(head+i)%kWorkSlots];
    if (!item || !visitor(context,*item)) return WorkCheckpointStatus::kUnknown;
  }
  return WorkCheckpointStatus::kOk;
}

RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::commit_work_restore(RestoreReservation reservation) noexcept {
  if (!restore_active_ || reservation.token == 0 || reservation.instance == 0 ||
      reservation.token != restore_token_ || reservation.instance != restore_instance_ ||
      count_ != 0 || pending_) return WorkCheckpointStatus::kStaleReference;
  head_ = 0;
  count_ = restore_staged_count_;
  work_bytes_ = restore_staged_bytes_;
  context_incomplete_ = context_incomplete_ || restore_context_incomplete_;
  if (restore_context_incomplete_)
    for (std::size_t i = 0; i < count_; ++i) work_[i]->context_incomplete = true;
  restore_active_ = false;
  restore_context_incomplete_ = false;
  restore_token_ = 0;
  restore_staged_count_ = 0;
  restore_staged_bytes_ = 0;
  restore_instance_ = 0;
  return WorkCheckpointStatus::kOk;
}

RuntimeReceivingParticipant::WorkCheckpointStatus
RuntimeReceivingParticipant::cancel_work_restore(RestoreReservation reservation) noexcept {
  if (!restore_active_ || reservation.token == 0 || reservation.instance == 0 ||
      reservation.token != restore_token_ || reservation.instance != restore_instance_)
    return WorkCheckpointStatus::kStaleReference;
  for (std::size_t i = 0; i < restore_staged_count_; ++i) work_[i].reset();
  restore_active_ = false;
  restore_context_incomplete_ = false;
  restore_token_ = 0;
  restore_staged_count_ = 0;
  restore_staged_bytes_ = 0;
  restore_instance_ = 0;
  return WorkCheckpointStatus::kOk;
}

bool RuntimeReceivingParticipant::canonical_exit_history_retained(
    void* owner, const ProcessIdentity& identity, std::uint64_t exit_ns) {
  auto& self = *static_cast<RuntimeReceivingParticipant*>(owner);
  RetainedState::Anchor anchor{};
  if (identity.host_boot_uuid.size() != 36) return false;
  auto nibble = [](char c) -> int {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
  };
  std::size_t index = 0;
  for (std::size_t i = 0; i < identity.host_boot_uuid.size();) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (identity.host_boot_uuid[i++] != '-') return false;
      continue;
    }
    if (i + 1 >= identity.host_boot_uuid.size() || index == anchor.host_boot_id.size()) return false;
    const int high = nibble(identity.host_boot_uuid[i++]);
    const int low = nibble(identity.host_boot_uuid[i++]);
    if (high < 0 || low < 0) return false;
    anchor.host_boot_id[index++] = static_cast<std::uint8_t>((high << 4) | low);
  }
  std::uint64_t group{};
  const auto parsed = std::from_chars(identity.cgroup_uuid.data(),
      identity.cgroup_uuid.data() + identity.cgroup_uuid.size(), group, 10);
  if (parsed.ec != std::errc{} || parsed.ptr != identity.cgroup_uuid.data() + identity.cgroup_uuid.size() ||
      group == 0 || index != anchor.host_boot_id.size()) return false;
  for (std::size_t i = 0; i < sizeof(group); ++i)
    anchor.cgroup_id[i] = static_cast<std::uint8_t>(group >> (i * 8));
  anchor.birth_boottime_ns = identity.birth_boottime_ns;
  anchor.host_pid = identity.host_pid;
  anchor.mount_namespace_id = identity.mount_namespace_id;
  RetainedState::LifetimeView lifetime;
  if (self.retained_.inspect_lifetime(anchor, lifetime) != RetainedState::Status::kOk ||
      !lifetime.has_verified_exit || lifetime.verified_exit_boottime_ns != exit_ns ||
      lifetime.reclaiming) return false;
  for (const auto pin : lifetime.pin_counts) if (pin != 0) return false;
  // Later queued assessments still own their exact event and may require this
  // process or its complete parent identity. Never dematerialize underneath them.
  const auto count = self.restore_active_ ? self.restore_staged_count_ : self.count_;
  const auto head = self.restore_active_ ? 0 : self.head_;
  if (count > kWorkSlots || head >= kWorkSlots) return false;
  for (std::size_t i = 1; i < count; ++i) {
    const auto& work = self.work_[(head + i) % kWorkSlots];
    if (!work) return false;
    const bool needed = std::visit([&](const auto& event) {
      const bool same = event.host_boot_uuid == identity.host_boot_uuid &&
          event.cgroup_uuid == identity.cgroup_uuid && event.birth_time_ns == identity.birth_boottime_ns &&
          event.host_pid == identity.host_pid && event.mnt_ns_id == identity.mount_namespace_id;
      if constexpr (std::is_same_v<std::decay_t<decltype(event)>, ParsedProcessExec>)
        return same || (event.has_parent_anchor && event.parent_host_boot_uuid == identity.host_boot_uuid &&
            event.parent_cgroup_uuid == identity.cgroup_uuid &&
            event.parent_birth_time_ns == identity.birth_boottime_ns &&
            event.parent_host_pid == identity.host_pid && event.parent_mnt_ns_id == identity.mount_namespace_id);
      else return same;
    }, work->observation);
    if (needed) return false;
  }
  return true;
}

}  // namespace kargus::assess
