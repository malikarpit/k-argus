#include "kargus/assess/runtime_receiving.hpp"

#include <new>
#include <charconv>
#include <limits>

namespace kargus::assess {
namespace {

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
    // Reject configurations already larger than the published node ceiling
    // from payload storage alone, before any arena allocation is attempted.
    const auto minimum_resident = values[1] * sizeof(RetainedState::Anchor) +
        values[2] * sizeof(RetainedState::EvidenceRef) +
        values[3] * RetainedState::kMaxResourceBytes;
    if (minimum_resident > 32'000'000ULL) return std::nullopt;
    return ObservationStateProfile{static_cast<std::uint32_t>(values[1]),
        static_cast<std::uint32_t>(values[2]), static_cast<std::uint32_t>(values[3]),
        values[4], static_cast<std::uint32_t>(values[5])};
  }
}

RuntimeReceivingParticipant::RuntimeReceivingParticipant(
    CausalDagEngine& graph, EvidenceArchive& archive, RetainedState& retained)
    : graph_(graph), archive_(archive), retained_(retained) {}

RuntimeReceivingParticipant::~RuntimeReceivingParticipant() {
  if (pending_) cancel_exec(Reservation{pending_token_});
  for (auto& item : work_) {
    if (item) (void)archive_.unpin(archive_ref(item->evidence));
  }
}

AdmissionParticipant::Status RuntimeReceivingParticipant::prepare_observation(
    const VerifiedEvidence& verified, const RetainedState::EvidenceRef& reference,
    std::uint64_t trusted_now, Reservation& out) {
  out = {};
  if (pending_ || count_ == kWorkSlots) return Status::kResourceLimit;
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
    pending->context_incomplete = context_incomplete_;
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
    if (pending->owned_bytes > kWorkByteCeiling - work_bytes_) return Status::kResourceLimit;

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
  if (!pending_ || reservation.token == 0 || reservation.token != pending_token_ ||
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
    cancel_exec(reservation);
    mark_unknown();
    return Status::kUnknown;
  }
  pending_->revision = revision;
  pending_->context_incomplete = pending_->context_incomplete || context_incomplete_;
  graph_reservation_ = {};
  return Status::kOk;
}

bool RuntimeReceivingParticipant::finalize_observation(Reservation reservation) noexcept {
  if (!pending_ || reservation.token == 0 || reservation.token != pending_token_ ||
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

void RuntimeReceivingParticipant::mark_unknown() noexcept {
  context_incomplete_ = true;
  if (pending_) pending_->context_incomplete = true;
  for (auto& work : work_) if (work) work->context_incomplete = true;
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
std::size_t RuntimeReceivingParticipant::owned_work_bytes() const noexcept { return work_bytes_; }
bool RuntimeReceivingParticipant::context_incomplete() const noexcept { return context_incomplete_; }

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
  for (std::size_t i = 1; i < self.count_; ++i) {
    const auto& work = self.work_[(self.head_ + i) % kWorkSlots];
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
