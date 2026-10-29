#pragma once

#include "kargus/assess/evidence_archive.hpp"
#include "kargus/assess/local_v2_replay.hpp"
#include "kargus/assess/proto_decoder.hpp"
#include "kargus/assess/retained_state.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace kargus::assess {

// Synchronous coordinator boundary for reserving and committing graph and
// assessment state associated with one verified observation.
class AdmissionParticipant {
 public:
  struct Reservation {
    std::uint64_t token{};
  };
  enum class Status : std::uint8_t {
    kOk,
    kResourceLimit,
    kIncomplete,
    kInvalidCausality,
    kUnknown,
  };

  virtual ~AdmissionParticipant() = default;
  virtual Status prepare_exec(const VerifiedEvidence& evidence,
                              const RetainedState::EvidenceRef& evidence_ref,
                              std::uint64_t trusted_now_boottime_ns,
                              Reservation& out) {
    (void)evidence;
    (void)evidence_ref;
    (void)trusted_now_boottime_ns;
    (void)out;
    return Status::kIncomplete;
  }
  virtual Status commit_exec(Reservation reservation,
                             RetainedState::RevisionRef revision) {
    (void)reservation;
    (void)revision;
    return Status::kIncomplete;
  }
  virtual Status prepare_observation(const VerifiedEvidence& evidence,
                                     const RetainedState::EvidenceRef& evidence_ref,
                                     std::uint64_t trusted_now_boottime_ns,
                                     Reservation& out);
  virtual Status commit_observation(const VerifiedEvidence& evidence,
                                    Reservation reservation,
                                    RetainedState::RevisionRef revision);
  // Called only after replay identity commit succeeds. Participants that stage
  // work privately may publish it here; existing synchronous implementations
  // retain their historical behavior through this successful default.
  virtual bool finalize_observation(Reservation reservation) noexcept {
    (void)reservation;
    return true;
  }
  virtual void cancel_exec(Reservation reservation) noexcept = 0;
  virtual void mark_unknown() noexcept = 0;
};

class ReceivingStore {
 public:
  enum class Outcome : std::uint8_t {
    kAccepted,
    kDuplicate,
    kReplayed,
    kConflict,
    kInvalidCausality,
    kExpired,
    kIncomplete,
    kResourceLimit,
    kUnknown,
    kWrongBoot,
    kUnauthenticated,
    kInvalid,
    kUnavailable,
  };

  enum class Modality : std::uint8_t { kNone, kExec, kSocketConnect, kFileOpen, kLifecycle };

  struct Receipt {
    Outcome outcome{Outcome::kUnknown};
    Modality modality{Modality::kNone};
    RetainedState::RevisionRef revision{};
    EvidenceArchive::ArchiveRef evidence{};
    RetainedState::SignerId signer_id{};
    std::uint64_t producer_epoch{};
    std::uint64_t producer_sequence{};
    std::array<std::uint8_t, 32> payload_digest{};
    bool replay_gap{};
    bool context_incomplete{};
  };

  struct ReclaimResult {
    std::size_t lifetimes_reclaimed{};
    RetainedState::Status retained_status{RetainedState::Status::kOk};
    EvidenceArchive::Status archive_status{EvidenceArchive::Status::kOk};
  };

  ReceivingStore(LocalV2Replay& replay, EvidenceArchive& archive,
                 RetainedState& retained,
                 const ProtoDecoder::TrustedEvidenceKeys& trusted_keys,
                 AdmissionParticipant& participant);

  // Input is the exact signed EvidenceObject envelope body, excluding any
  // transport length prefix. The archive digest/reference covers these bytes.
  Outcome receive_exec(std::span<const std::uint8_t> signed_envelope,
                       std::uint64_t trusted_now_boottime_ns,
                       Receipt& receipt);
  Outcome receive_observation(std::span<const std::uint8_t> signed_envelope,
                              std::uint64_t trusted_now_boottime_ns,
                              Receipt& receipt);
  // Coordinates release of compact revisions' owned archive pins before the
  // archive FIFO can reclaim those exact immutable records.
  ReclaimResult reclaim(std::uint64_t trusted_now_boottime_ns);

 private:
  Outcome receive(std::span<const std::uint8_t> signed_envelope,
                  std::uint64_t trusted_now_boottime_ns, Receipt& receipt,
                  bool exec_only);
  static bool release_archive_reference(void* context,
      const RetainedState::EvidenceRef& evidence) noexcept;
  LocalV2Replay& replay_;
  EvidenceArchive& archive_;
  RetainedState& retained_;
  const ProtoDecoder::TrustedEvidenceKeys& trusted_keys_;
  AdmissionParticipant& participant_;
  bool pending_{};
};

}  // namespace kargus::assess
