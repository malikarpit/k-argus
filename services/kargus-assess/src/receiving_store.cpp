#include "kargus/assess/receiving_store.hpp"

#include "blake3.h"
#include "kargus/assess/observation_clock.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <exception>
#include <string_view>

namespace kargus::assess {
namespace {

constexpr std::string_view kLocalV2Type =
    "application/vnd.kargus.local-observation.v2+proto";

std::array<std::uint8_t, 32> digest(std::span<const std::uint8_t> bytes) {
  std::array<std::uint8_t, 32> value{};
  blake3_hasher hasher;
  blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, bytes.data(), bytes.size());
  blake3_hasher_finalize(&hasher, value.data(), value.size());
  return value;
}

std::array<std::uint8_t, 32> signer_digest(std::string_view signer_key_id) {
  std::array<std::uint8_t, 32> value{};
  blake3_hasher hasher;
  blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, signer_key_id.data(), signer_key_id.size());
  blake3_hasher_finalize(&hasher, value.data(), value.size());
  return value;
}

bool decode_boot_id(std::string_view text, std::array<std::uint8_t, 16>& bytes) {
  if (text.size() != 36) return false;
  std::size_t out = 0;
  int high = -1;
  for (const auto c : text) {
    if (c == '-') continue;
    const auto digit = c >= '0' && c <= '9' ? c - '0'
        : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
    if (digit < 0) return false;
    if (high < 0) {
      high = digit;
    } else {
      if (out >= bytes.size()) return false;
      bytes[out++] = static_cast<std::uint8_t>((high << 4) | digit);
      high = -1;
    }
  }
  return out == bytes.size() && high < 0 &&
      std::any_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b != 0; });
}

bool decode_cgroup_id(std::string_view text, std::array<std::uint8_t, 16>& bytes) {
  std::uint64_t value = 0;
  const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value, 10);
  if (text.empty() || parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() ||
      value == 0) return false;
  for (std::size_t i = 0; i < sizeof(value); ++i)
    bytes[i] = static_cast<std::uint8_t>(value >> (i * 8));
  return true;
}

ReceivingStore::Outcome retained_outcome(RetainedState::Status status) {
  switch (status) {
    case RetainedState::Status::kOk: return ReceivingStore::Outcome::kAccepted;
    case RetainedState::Status::kDuplicate: return ReceivingStore::Outcome::kDuplicate;
    case RetainedState::Status::kConflict: return ReceivingStore::Outcome::kConflict;
    case RetainedState::Status::kInvalidCausality: return ReceivingStore::Outcome::kInvalidCausality;
    case RetainedState::Status::kIncomplete: return ReceivingStore::Outcome::kIncomplete;
    case RetainedState::Status::kWrongBoot: return ReceivingStore::Outcome::kWrongBoot;
    case RetainedState::Status::kFutureTimestamp:
    case RetainedState::Status::kClockRollback: return ReceivingStore::Outcome::kInvalidCausality;
    case RetainedState::Status::kResourceLimit:
    case RetainedState::Status::kPinned: return ReceivingStore::Outcome::kResourceLimit;
    case RetainedState::Status::kStaleReference:
    case RetainedState::Status::kNotFound:
    case RetainedState::Status::kInvalidReservation: return ReceivingStore::Outcome::kUnknown;
  }
  return ReceivingStore::Outcome::kUnknown;
}

ReceivingStore::Outcome replay_outcome(LocalV2Replay::Status status) {
  switch (status) {
    case LocalV2Replay::Status::AlreadyCommitted: return ReceivingStore::Outcome::kDuplicate;
    case LocalV2Replay::Status::Replayed: return ReceivingStore::Outcome::kReplayed;
    case LocalV2Replay::Status::Conflict: return ReceivingStore::Outcome::kConflict;
    case LocalV2Replay::Status::WrongBoot: return ReceivingStore::Outcome::kWrongBoot;
    case LocalV2Replay::Status::Invalid: return ReceivingStore::Outcome::kInvalidCausality;
    case LocalV2Replay::Status::ResourceLimit: return ReceivingStore::Outcome::kResourceLimit;
    case LocalV2Replay::Status::Unknown:
    case LocalV2Replay::Status::Unavailable: return ReceivingStore::Outcome::kUnknown;
    case LocalV2Replay::Status::Prepared: return ReceivingStore::Outcome::kUnknown;
  }
  return ReceivingStore::Outcome::kUnknown;
}

ReceivingStore::Outcome participant_outcome(AdmissionParticipant::Status status) {
  switch (status) {
    case AdmissionParticipant::Status::kOk: return ReceivingStore::Outcome::kAccepted;
    case AdmissionParticipant::Status::kResourceLimit: return ReceivingStore::Outcome::kResourceLimit;
    case AdmissionParticipant::Status::kIncomplete: return ReceivingStore::Outcome::kIncomplete;
    case AdmissionParticipant::Status::kInvalidCausality:
      return ReceivingStore::Outcome::kInvalidCausality;
    case AdmissionParticipant::Status::kUnknown: return ReceivingStore::Outcome::kUnknown;
  }
  return ReceivingStore::Outcome::kUnknown;
}

struct ObservationContext {
  std::string_view boot;
  std::string_view cgroup;
  std::uint64_t birth{};
  std::uint32_t pid{};
  std::uint64_t mount_namespace{};
  std::uint64_t event{};
  std::uint64_t observed{};
  std::uint64_t receive{};
  std::uint64_t process{};
  std::uint64_t validity{};
};

template <typename Observation>
ObservationContext context_of(const Observation& observation) {
  return {observation.host_boot_uuid, observation.cgroup_uuid,
          observation.birth_time_ns, observation.host_pid, observation.mnt_ns_id,
          observation.event_time_ns, observation.observed_time_ns,
          observation.receive_time_ns, observation.process_time_ns,
          observation.validity_time_ns};
}

bool has_incomplete_retained_context(const ParsedEvidence& evidence,
                                     const RetainedState& retained) {
  auto check = [&](std::string_view boot, std::string_view cgroup,
                   std::uint64_t birth, std::uint32_t pid,
                   std::uint64_t mount_namespace) {
    RetainedState::Anchor anchor{};
    if (!decode_boot_id(boot, anchor.host_boot_id) ||
        !decode_cgroup_id(cgroup, anchor.cgroup_id)) return true;
    anchor.birth_boottime_ns = birth;
    anchor.host_pid = pid;
    anchor.mount_namespace_id = mount_namespace;
    bool incomplete{};
    const auto status = retained.lifetime_context_incomplete(anchor, incomplete);
    return status != RetainedState::Status::kOk || incomplete;
  };
  if (evidence.exec_payload) {
    const auto& value = *evidence.exec_payload;
    return value.traversal_uncertainty || value.parent_identity_incomplete ||
        check(value.host_boot_uuid, value.cgroup_uuid, value.birth_time_ns,
              value.host_pid, value.mnt_ns_id);
  }
  if (evidence.connect_payload) {
    const auto& value = *evidence.connect_payload;
    return check(value.host_boot_uuid, value.cgroup_uuid, value.birth_time_ns,
                 value.host_pid, value.mnt_ns_id);
  }
  if (evidence.file_payload) {
    const auto& value = *evidence.file_payload;
    return check(value.host_boot_uuid, value.cgroup_uuid, value.birth_time_ns,
                 value.host_pid, value.mnt_ns_id);
  }
  if (evidence.lifecycle_payload) {
    const auto& value = *evidence.lifecycle_payload;
    const bool target_incomplete = check(value.host_boot_uuid, value.cgroup_uuid,
        value.birth_time_ns, value.host_pid, value.mnt_ns_id);
    if (!value.is_fork()) return target_incomplete;
    return target_incomplete || check(value.child_host_boot_uuid, value.child_cgroup_uuid,
        value.child_birth_time_ns, value.child_host_pid, value.child_mnt_ns_id);
  }
  return true;
}

bool valid_common_context(const ObservationContext& context) {
  return context.event != 0 && context.event <= context.observed &&
      context.observed <= context.receive && context.receive <= context.process &&
      context.birth != 0 && context.birth <= context.event && !context.cgroup.empty() &&
      context.mount_namespace != 0 && context.pid != 0;
}

bool valid_lifecycle(const ParsedLifecycle& lifecycle, std::uint64_t trusted_now) {
  if (lifecycle.is_fork()) {
    std::array<std::uint8_t, 16> child_boot{};
    std::array<std::uint8_t, 16> parent_boot{};
    std::array<std::uint8_t, 16> child_cgroup{};
    if (!lifecycle.has_child_anchor || lifecycle.child_pid == 0 ||
        lifecycle.child_pid != lifecycle.child_host_pid || lifecycle.child_birth_time_ns == 0 ||
        lifecycle.child_host_pid == lifecycle.host_pid ||
        lifecycle.child_birth_time_ns < lifecycle.birth_time_ns ||
        lifecycle.child_birth_time_ns > lifecycle.event_time_ns ||
        lifecycle.child_birth_time_ns > trusted_now || lifecycle.child_host_pid == 0 ||
        lifecycle.child_mnt_ns_id == 0 ||
        !decode_boot_id(lifecycle.host_boot_uuid, parent_boot) ||
        !decode_boot_id(lifecycle.child_host_boot_uuid, child_boot) ||
        parent_boot != child_boot ||
        !decode_cgroup_id(lifecycle.child_cgroup_uuid, child_cgroup)) return false;
    return true;
  }
  if (lifecycle.is_exit())
    return lifecycle.event_time_ns >= lifecycle.birth_time_ns &&
        (lifecycle.child_pid == 0 || lifecycle.child_pid == lifecycle.host_pid);
  return lifecycle.is_cred();
}

}  // namespace

AdmissionParticipant::Status AdmissionParticipant::prepare_observation(
    const VerifiedEvidence& evidence, const RetainedState::EvidenceRef& evidence_ref,
    std::uint64_t trusted_now_boottime_ns, Reservation& out) {
  if (evidence->exec_payload)
    return prepare_exec(evidence, evidence_ref, trusted_now_boottime_ns, out);
  return Status::kIncomplete;
}

AdmissionParticipant::Status AdmissionParticipant::commit_observation(
    const VerifiedEvidence& evidence, Reservation reservation,
    RetainedState::RevisionRef revision) {
  if (evidence->exec_payload) return commit_exec(reservation, revision);
  return Status::kIncomplete;
}

bool AdmitReservationToken::cancel() noexcept {
  bool ok = true;
  if (proposal_active_ && proposal_pool_ != nullptr) {
    proposal_pool_->cancel(proposal_reservation_);
    proposal_active_ = false;
  }
  if (counterfactual_active_ && counterfactual_pool_ != nullptr) {
    counterfactual_pool_->cancel(counterfactual_reservation_);
    counterfactual_active_ = false;
  }
  if (traversal_active_ && traversal_pool_ != nullptr) {
    traversal_pool_->cancel(traversal_scratch_);
    traversal_active_ = false;
  }
  if (window_active_ && window_pool_ != nullptr) {
    window_pool_->cancel(window_reservation_);
    window_active_ = false;
  }
  if (participant_active_ && participant_ != nullptr) {
    if (participant_reservation_.token != 0) {
      participant_->cancel_exec(participant_reservation_);
    }
    participant_active_ = false;
  }
  if (retained_ != nullptr) {
    switch (retained_kind_) {
      case RetainedKind::kExec:
        retained_->cancel_exec(compact_reservation_);
        break;
      case RetainedKind::kExit:
        retained_->cancel_exit(exit_reservation_);
        break;
      case RetainedKind::kLifetimes:
        retained_->cancel_lifetimes(lifetime_reservation_);
        break;
      case RetainedKind::kNone:
        break;
    }
    retained_kind_ = RetainedKind::kNone;
  }
  if (archive_pin_active_ && archive_ != nullptr) {
    (void)archive_->unpin(preview_);
    archive_pin_active_ = false;
  }
  if (archive_active_ && archive_ != nullptr) {
    if (archive_->cancel(archive_reservation_) != EvidenceArchive::Status::kOk) {
      ok = false;
    }
    archive_active_ = false;
  }
  return ok;
}

void AdmitReservationToken::disarm() noexcept {
  archive_ = nullptr;
  archive_active_ = false;
  archive_pin_active_ = false;
  retained_ = nullptr;
  retained_kind_ = RetainedKind::kNone;
  participant_ = nullptr;
  participant_active_ = false;
  window_pool_ = nullptr;
  window_active_ = false;
  traversal_pool_ = nullptr;
  traversal_active_ = false;
  counterfactual_pool_ = nullptr;
  counterfactual_active_ = false;
  proposal_pool_ = nullptr;
  proposal_active_ = false;
}

ReceivingStore::ReceivingStore(LocalV2Replay& replay, EvidenceArchive& archive,
    RetainedState& retained, const ProtoDecoder::TrustedEvidenceKeys& trusted_keys,
    AdmissionParticipant& participant)
    : replay_(replay), archive_(archive), retained_(retained),
      trusted_keys_(trusted_keys), participant_(participant) {}

bool ReceivingStore::release_archive_reference(void* context,
    const RetainedState::EvidenceRef& evidence) noexcept {
  auto& archive = *static_cast<EvidenceArchive*>(context);
  EvidenceArchive::ArchiveRef ref{};
  ref.absolute_offset = evidence.append_log_offset;
  ref.generation = evidence.archive_generation;
  ref.length = evidence.length;
  ref.digest = evidence.digest;
  return archive.unpin(ref) == EvidenceArchive::Status::kOk;
}

ReceivingStore::ReclaimResult ReceivingStore::reclaim(
    std::uint64_t trusted_now_boottime_ns) {
  ReclaimResult result{};
  result.lifetimes_reclaimed = retained_.reclaim(trusted_now_boottime_ns,
      &ReceivingStore::release_archive_reference, &archive_);
  result.retained_status = retained_.last_reclaim_status();
  if (result.retained_status != RetainedState::Status::kOk) {
    result.archive_status = EvidenceArchive::Status::kUnknown;
    return result;
  }
  const auto floor = trusted_now_boottime_ns >= RetainedState::kRequiredRetentionNs
      ? trusted_now_boottime_ns - RetainedState::kRequiredRetentionNs : 0;
  result.archive_status = archive_.reclaim(trusted_now_boottime_ns, floor);
  return result;
}

ReceivingStore::Outcome ReceivingStore::receive_exec(
    std::span<const std::uint8_t> signed_envelope,
    std::uint64_t trusted_now_boottime_ns, Receipt& receipt) {
  return receive(signed_envelope, trusted_now_boottime_ns, receipt, true);
}

ReceivingStore::Outcome ReceivingStore::receive_observation(
    std::span<const std::uint8_t> signed_envelope,
    std::uint64_t trusted_now_boottime_ns, Receipt& receipt) {
  return receive(signed_envelope, trusted_now_boottime_ns, receipt, false);
}

ReceivingStore::Outcome ReceivingStore::prepare_admission(
    std::span<const std::uint8_t> signed_envelope,
    std::uint64_t trusted_now_boottime_ns,
    AdmitReservationToken& out_token,
    Receipt& receipt,
    bool exec_only) {
  out_token.cancel();
  receipt = {};
  bool unknown_notified = false;
  auto mark_context_incomplete = [&]() {
    receipt.context_incomplete = true;
    if (!unknown_notified) {
      participant_.mark_unknown();
      unknown_notified = true;
    }
  };
  if (pending_) {
    receipt.context_incomplete = true;
    return receipt.outcome = Outcome::kUnknown;
  }
  if (trusted_now_boottime_ns == 0 || signed_envelope.empty() ||
      signed_envelope.size() > ProtoDecoder::MAX_FRAME_SIZE)
    return receipt.outcome = Outcome::kInvalid;
  if (archive_.status() != EvidenceArchive::Status::kOk) {
    replay_.mark_history_uncertain();
    mark_context_incomplete();
    return receipt.outcome = Outcome::kUnavailable;
  }

  EvidenceVerificationFailure verification_failure = EvidenceVerificationFailure::Invalid;
  auto verified = ProtoDecoder::parse_and_verify_evidence_object(
      signed_envelope.data(), signed_envelope.size(), trusted_keys_, verification_failure);
  if (!verified) {
    receipt.outcome = verification_failure == EvidenceVerificationFailure::Unauthenticated
        ? Outcome::kUnauthenticated : Outcome::kInvalid;
    return receipt.outcome;
  }
  const auto& evidence = verified->get();
  if (evidence.payload_type != kLocalV2Type)
    return receipt.outcome = Outcome::kInvalid;

  ObservationContext context{};
  bool is_exec = false;
  if (evidence.exec_payload) {
    receipt.modality = Modality::kExec;
    context = context_of(*evidence.exec_payload);
    is_exec = true;
  } else if (evidence.connect_payload) {
    receipt.modality = Modality::kSocketConnect;
    context = context_of(*evidence.connect_payload);
  } else if (evidence.file_payload) {
    receipt.modality = Modality::kFileOpen;
    context = context_of(*evidence.file_payload);
  } else if (evidence.lifecycle_payload) {
    receipt.modality = Modality::kLifecycle;
    context = context_of(*evidence.lifecycle_payload);
  } else {
    return receipt.outcome = Outcome::kInvalid;
  }
  if (exec_only && !is_exec) {
    receipt.modality = Modality::kNone;
    return receipt.outcome = Outcome::kInvalid;
  }

  const auto signer = signer_digest(evidence.verified_signer_key_id);
  const auto payload_hash = digest(evidence.raw_payload);
  receipt.signer_id = signer;
  receipt.producer_epoch = evidence.producer_epoch;
  receipt.producer_sequence = evidence.producer_sequence;
  receipt.payload_digest = payload_hash;
  const auto prior = replay_.lookup(signer, context.boot,
      evidence.producer_epoch, evidence.producer_sequence, payload_hash,
      trusted_now_boottime_ns);
  if (replay_.history_uncertain()) mark_context_incomplete();
  if (prior) {
    receipt.outcome = replay_outcome(*prior);
    if (*prior == LocalV2Replay::Status::AlreadyCommitted) {
      const auto confirmed = participant_.confirm_prior_admission(*verified, signer, payload_hash);
      if (confirmed != AdmissionParticipant::Status::kOk) {
        receipt.outcome = participant_outcome(confirmed);
        if (receipt.outcome == Outcome::kUnknown) {
          replay_.mark_history_uncertain();
          mark_context_incomplete();
          pending_ = true;
        }
        return receipt.outcome;
      }
    }
    if (*prior == LocalV2Replay::Status::AlreadyCommitted &&
        has_incomplete_retained_context(evidence, retained_))
      mark_context_incomplete();
    if (*prior == LocalV2Replay::Status::Unknown ||
        *prior == LocalV2Replay::Status::Unavailable) {
      replay_.mark_history_uncertain();
      mark_context_incomplete();
      pending_ = true;
    }
    return receipt.outcome;
  }
  if (!valid_common_context(context))
    return receipt.outcome = Outcome::kInvalidCausality;
  if (trusted_now_boottime_ns < context.process)
    return receipt.outcome = Outcome::kInvalidCausality;
  if (trusted_now_boottime_ns >= context.validity)
    return receipt.outcome = Outcome::kExpired;
  const bool fresh = [&]() {
    if (evidence.exec_payload) return observation_fresh_at(*evidence.exec_payload, trusted_now_boottime_ns);
    if (evidence.connect_payload) return observation_fresh_at(*evidence.connect_payload, trusted_now_boottime_ns);
    if (evidence.file_payload) return observation_fresh_at(*evidence.file_payload, trusted_now_boottime_ns);
    return observation_fresh_at(*evidence.lifecycle_payload, trusted_now_boottime_ns);
  }();
  if (!fresh) return receipt.outcome = Outcome::kIncomplete;
  if (evidence.lifecycle_payload && !valid_lifecycle(*evidence.lifecycle_payload,
                                                       trusted_now_boottime_ns))
    return receipt.outcome = Outcome::kInvalidCausality;
  if (replay_.history_uncertain()) mark_context_incomplete();

  RetainedState::Anchor anchor{};
  if (!decode_boot_id(context.boot, anchor.host_boot_id))
    return receipt.outcome = Outcome::kWrongBoot;
  if (!decode_cgroup_id(context.cgroup, anchor.cgroup_id))
    return receipt.outcome = Outcome::kInvalidCausality;
  anchor.birth_boottime_ns = context.birth;
  anchor.host_pid = context.pid;
  anchor.mount_namespace_id = context.mount_namespace;

  EvidenceArchive::Reservation archive_reservation{};
  const auto archive_prepared = archive_.prepare(signed_envelope, context.observed,
                                                  archive_reservation);
  if (archive_prepared != EvidenceArchive::Status::kOk) {
    receipt.outcome = archive_prepared == EvidenceArchive::Status::kResourceLimit
        ? Outcome::kResourceLimit : Outcome::kUnknown;
    if (receipt.outcome == Outcome::kUnknown) {
      replay_.mark_history_uncertain();
      mark_context_incomplete();
    }
    return receipt.outcome;
  }

  EvidenceArchive::ArchiveRef preview{};
  if (archive_.describe_pending(archive_reservation, preview) != EvidenceArchive::Status::kOk) {
    (void)archive_.cancel(archive_reservation);
    replay_.mark_history_uncertain();
    mark_context_incomplete();
    pending_ = true;
    return receipt.outcome = Outcome::kUnknown;
  }

  AdmitReservationToken token;
  token.set_archive_reservation(archive_, archive_reservation, preview);

  RetainedState::EvidenceRef compact_evidence{};
  compact_evidence.append_log_offset = preview.absolute_offset;
  compact_evidence.archive_generation = preview.generation;
  compact_evidence.length = preview.length;
  compact_evidence.producer_epoch = evidence.producer_epoch;
  compact_evidence.sequence = evidence.producer_sequence;
  compact_evidence.digest = preview.digest;

  if (evidence.exec_payload) {
    if (evidence.exec_payload->traversal_uncertainty ||
        evidence.exec_payload->parent_identity_incomplete)
      mark_context_incomplete();
    bool prior_context_incomplete{};
    const auto context_status = retained_.lifetime_context_incomplete(
        anchor, prior_context_incomplete);
    if (context_status == RetainedState::Status::kOk && prior_context_incomplete)
      mark_context_incomplete();
    else if (context_status != RetainedState::Status::kOk &&
             context_status != RetainedState::Status::kNotFound) {
      if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
      return receipt.outcome = retained_outcome(context_status);
    }
    RetainedState::ExecInput compact_input{};
    compact_input.anchor = anchor;
    compact_input.resource_key = evidence.exec_payload->binary_path;
    compact_input.observed_boottime_ns = context.observed;
    compact_input.evidence = compact_evidence;
    compact_input.signer_id = signer;
    compact_input.archive_reference_owned = true;
    compact_input.context_incomplete = receipt.context_incomplete;
    RetainedState::Reservation compact_reservation{};
    const auto compact_prepared = retained_.prepare_exec(
        compact_input, trusted_now_boottime_ns, compact_reservation);
    if (compact_prepared != RetainedState::Status::kOk) {
      if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
      if (compact_prepared == RetainedState::Status::kDuplicate) {
        replay_.mark_history_uncertain();
        mark_context_incomplete();
        return receipt.outcome = Outcome::kIncomplete;
      }
      return receipt.outcome = retained_outcome(compact_prepared);
    }
    token.set_compact_reservation(retained_, compact_reservation);
  } else if (evidence.lifecycle_payload && evidence.lifecycle_payload->is_exit()) {
    bool prior_context_incomplete{};
    const auto context_status = retained_.lifetime_context_incomplete(
        anchor, prior_context_incomplete);
    if (context_status == RetainedState::Status::kOk && prior_context_incomplete)
      mark_context_incomplete();
    else if (context_status != RetainedState::Status::kOk &&
             context_status != RetainedState::Status::kNotFound) {
      if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
      return receipt.outcome = retained_outcome(context_status);
    }
    RetainedState::ExitReservation exit_reservation{};
    const auto exit_prepared = retained_.prepare_exit(anchor,
        evidence.lifecycle_payload->event_time_ns, trusted_now_boottime_ns,
        true, exit_reservation);
    if (exit_prepared != RetainedState::Status::kOk) {
      if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
      if (exit_prepared == RetainedState::Status::kNotFound)
        return receipt.outcome = Outcome::kIncomplete;
      return receipt.outcome = retained_outcome(exit_prepared);
    }
    token.set_exit_reservation(retained_, exit_reservation);
  } else {
    std::array<RetainedState::LifetimeObservation, 2> observations{};
    observations[0] = {anchor, context.observed};
    std::size_t observation_count = 1;
    if (evidence.lifecycle_payload && evidence.lifecycle_payload->is_fork()) {
      const auto& lifecycle = *evidence.lifecycle_payload;
      auto& child = observations[1].anchor;
      if (!decode_boot_id(lifecycle.child_host_boot_uuid, child.host_boot_id) ||
          !decode_cgroup_id(lifecycle.child_cgroup_uuid, child.cgroup_id)) {
        if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
        return receipt.outcome = Outcome::kInvalidCausality;
      }
      child.birth_boottime_ns = lifecycle.child_birth_time_ns;
      child.host_pid = lifecycle.child_host_pid;
      child.mount_namespace_id = lifecycle.child_mnt_ns_id;
      observations[1].observed_boottime_ns = context.observed;
      observation_count = 2;
    }
    bool lifetime_context_incomplete{};
    RetainedState::LifetimeReservation lifetime_reservation{};
    const auto lifetime_prepared = retained_.prepare_lifetimes(
        std::span<const RetainedState::LifetimeObservation>(observations.data(),
                                                             observation_count),
        trusted_now_boottime_ns, lifetime_context_incomplete, lifetime_reservation);
    if (lifetime_prepared != RetainedState::Status::kOk) {
      if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
      return receipt.outcome = retained_outcome(lifetime_prepared);
    }
    token.set_lifetimes_reservation(retained_, lifetime_reservation);
    if (lifetime_context_incomplete) mark_context_incomplete();
  }

  AdmissionParticipant::Reservation participant_reservation{};
  AdmissionParticipant::Status participant_prepared = AdmissionParticipant::Status::kUnknown;
  try {
    participant_prepared = participant_.prepare_observation(
        *verified, compact_evidence, trusted_now_boottime_ns, participant_reservation);
  } catch (const std::exception&) {
    if (participant_reservation.token != 0) {
      token.set_participant_reservation(participant_, participant_reservation);
    }
    token.cancel();
    replay_.mark_history_uncertain();
    mark_context_incomplete();
    return receipt.outcome = Outcome::kUnknown;
  } catch (...) {
    if (participant_reservation.token != 0) {
      token.set_participant_reservation(participant_, participant_reservation);
    }
    token.cancel();
    replay_.mark_history_uncertain();
    mark_context_incomplete();
    return receipt.outcome = Outcome::kUnknown;
  }
  if (participant_reservation.token != 0) {
    token.set_participant_reservation(participant_, participant_reservation);
  }
  if (participant_prepared != AdmissionParticipant::Status::kOk) {
    const auto outcome = participant_outcome(participant_prepared);
    if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
    if (participant_prepared == AdmissionParticipant::Status::kUnknown) {
      replay_.mark_history_uncertain();
      mark_context_incomplete();
      return receipt.outcome = Outcome::kUnknown;
    }
    return receipt.outcome = outcome;
  }
  token.set_participant_reservation(participant_, participant_reservation);

  // 4. Analytical Window Reservation (F7 / Problem 2)
  const auto target = "cgroup:" + std::string(context.cgroup);
  const std::size_t estimated_window_bytes = sizeof(EvidenceItemView) + target.size() + 128;
  AnalyticalWindowReservation window_res{};
  const auto window_prep = window_pool_.prepare(target, estimated_window_bytes, window_res, trusted_now_boottime_ns);
  if (window_prep != AnalyticalWindowPool::Status::kOk) {
    if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
    return receipt.outcome = Outcome::kResourceLimit;
  }
  token.set_window_reservation(window_pool_, window_res);

  // 5. DAG Traversal Scratch Reservation (F7 / Problem 1)
  DAGTraversalScratch traversal_res{};
  const auto traversal_prep = traversal_pool_.prepare(traversal_res);
  if (traversal_prep != DAGTraversalScratchPool::Status::kOk) {
    if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
    return receipt.outcome = Outcome::kResourceLimit;
  }
  token.set_traversal_scratch(traversal_pool_, traversal_res);

  // 6. Counterfactual Reservation (F7 / Problem 4)
  CounterfactualReservation cf_res{};
  const auto cf_prep = counterfactual_pool_.prepare(cf_res);
  if (cf_prep != CounterfactualReservationPool::Status::kOk) {
    if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
    return receipt.outcome = Outcome::kResourceLimit;
  }
  token.set_counterfactual_reservation(counterfactual_pool_, cf_res);

  // 7. Proposal Reservation (F7 / Problem 4)
  ProposalReservation prop_res{};
  const auto prop_prep = proposal_pool_.prepare(prop_res);
  if (prop_prep != ProposalReservationPool::Status::kOk) {
    if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
    return receipt.outcome = Outcome::kResourceLimit;
  }
  token.set_proposal_reservation(proposal_pool_, prop_res);

  AdmitReservationToken::PreparedContext ctx;
  ctx.verified_evidence = std::move(verified);
  ctx.signer_id = signer;
  ctx.boot_id = std::string(context.boot);
  ctx.producer_epoch = evidence.producer_epoch;
  ctx.producer_sequence = evidence.producer_sequence;
  ctx.payload_hash = payload_hash;
  ctx.compact_evidence = compact_evidence;
  ctx.context_incomplete = receipt.context_incomplete;
  ctx.replay_gap = receipt.replay_gap;
  token.set_context(std::move(ctx));

  out_token = std::move(token);
  return receipt.outcome = Outcome::kAccepted;
}

ReceivingStore::Outcome ReceivingStore::commit_admission(
    AdmitReservationToken token,
    std::uint64_t trusted_now_boottime_ns,
    Receipt& receipt) {
  if (!token.is_valid()) {
    return receipt.outcome = Outcome::kUnknown;
  }
  const auto& ctx = token.context();
  if (!ctx.verified_evidence.has_value()) {
    token.cancel();
    return receipt.outcome = Outcome::kUnknown;
  }
  const auto& verified = *ctx.verified_evidence;

  bool unknown_notified = false;
  auto mark_context_incomplete = [&]() {
    receipt.context_incomplete = true;
    if (!unknown_notified) {
      participant_.mark_unknown();
      unknown_notified = true;
    }
  };

  auto replay_prepared = replay_.prepare(ctx.signer_id, ctx.boot_id,
      ctx.producer_epoch, ctx.producer_sequence, ctx.payload_hash,
      trusted_now_boottime_ns);
  if (replay_prepared.status != LocalV2Replay::Status::Prepared ||
      !replay_prepared.ticket.has_value()) {
    if (!token.cancel()) return receipt.outcome = Outcome::kUnknown;
    if (replay_prepared.status == LocalV2Replay::Status::Unknown ||
        replay_prepared.status == LocalV2Replay::Status::Unavailable) {
      replay_.mark_history_uncertain();
      mark_context_incomplete();
      pending_ = true;
      return receipt.outcome = Outcome::kUnknown;
    }
    return receipt.outcome = replay_outcome(replay_prepared.status);
  }
  pending_ = true;
  EvidenceArchive::ArchiveRef committed_evidence{};
  auto uncertain = [&]() {
    replay_.mark_history_uncertain();
    mark_context_incomplete();
    token.cancel();
    receipt.outcome = Outcome::kUnknown;
    return receipt.outcome;
  };
  if (replay_prepared.gap || ctx.replay_gap) {
    replay_.mark_history_uncertain();
    receipt.replay_gap = true;
    mark_context_incomplete();
  }

  if (archive_.commit(token.archive_reservation(), committed_evidence) != EvidenceArchive::Status::kOk)
    return uncertain();
  const auto& preview = token.preview();
  if (committed_evidence.absolute_offset != preview.absolute_offset ||
      committed_evidence.generation != preview.generation ||
      committed_evidence.length != preview.length || committed_evidence.digest != preview.digest)
    return uncertain();

  if (token.retained_kind() == AdmitReservationToken::RetainedKind::kExec) {
    if (archive_.pin(committed_evidence) != EvidenceArchive::Status::kOk)
      return uncertain();
    token.set_archive_pin_active(true);
  }

  RetainedState::RevisionRef revision{};
  if (token.retained_kind() == AdmitReservationToken::RetainedKind::kExec) {
    if (retained_.commit_exec(token.compact_reservation(), revision) != RetainedState::Status::kOk)
      return uncertain();
    token.set_archive_pin_active(false);
  } else if (token.retained_kind() == AdmitReservationToken::RetainedKind::kExit) {
    if (retained_.commit_exit(token.exit_reservation()) != RetainedState::Status::kOk)
      return uncertain();
  } else if (token.retained_kind() == AdmitReservationToken::RetainedKind::kLifetimes) {
    if (retained_.commit_lifetimes(token.lifetime_reservation()) != RetainedState::Status::kOk)
      return uncertain();
  }

  AdmissionParticipant::Status participant_committed = AdmissionParticipant::Status::kUnknown;
  try {
    participant_committed = participant_.commit_observation(verified,
        token.participant_reservation(), revision);
  } catch (const std::exception&) {
    return uncertain();
  } catch (...) {
    return uncertain();
  }
  if (participant_committed != AdmissionParticipant::Status::kOk) return uncertain();

  if (!replay_.commit(*replay_prepared.ticket)) return uncertain();
  if (!participant_.finalize_observation(token.participant_reservation())) return uncertain();

  if (token.has_window()) {
    window_pool_.commit(const_cast<AnalyticalWindowReservation&>(token.window_reservation()), trusted_now_boottime_ns);
  }
  if (token.has_traversal_scratch()) {
    traversal_pool_.commit(token.traversal_scratch());
  }
  if (token.has_counterfactual()) {
    counterfactual_pool_.commit(const_cast<CounterfactualReservation&>(token.counterfactual_reservation()));
  }
  if (token.has_proposal()) {
    proposal_pool_.commit(const_cast<ProposalReservation&>(token.proposal_reservation()));
  }

  token.disarm();
  pending_ = false;
  receipt.outcome = Outcome::kAccepted;
  receipt.revision = revision;
  receipt.evidence = committed_evidence;
  return receipt.outcome;
}

ReceivingStore::Outcome ReceivingStore::receive(
    std::span<const std::uint8_t> signed_envelope,
    std::uint64_t trusted_now_boottime_ns, Receipt& receipt, bool exec_only) {
  AdmitReservationToken token;
  const auto prep = prepare_admission(signed_envelope, trusted_now_boottime_ns,
                                      token, receipt, exec_only);
  if (prep != Outcome::kAccepted) {
    return prep;
  }
  return commit_admission(std::move(token), trusted_now_boottime_ns, receipt);
}

}  // namespace kargus::assess
