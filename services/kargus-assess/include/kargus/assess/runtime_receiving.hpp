#pragma once

#include "kargus/assess/receiving_store.hpp"

#include <array>
#include <memory>
#include <variant>

namespace kargus::assess {

struct ObservationStateProfile {
  std::uint32_t lifetime_capacity{};
  std::uint32_t revision_capacity{};
  std::uint32_t resource_capacity{};
  std::uint64_t archive_bytes{};
  std::uint32_t archive_records{};
};

// Startup configuration only. No threshold, retention or freshness override is
// permitted; qualification must justify these allocation bounds with evidence.
[[nodiscard]] std::optional<ObservationStateProfile> parse_observation_state_profile(
    std::string_view json);

// One owned work item per committed observation. This is downstream work, not
// historical state: exact signed history remains in the receiver's archive.
struct ObservationAssessmentWork {
  using Observation = std::variant<ParsedProcessExec, ParsedSocketConnect,
                                   ParsedFileOpen, ParsedLifecycle>;
  Observation observation;
  ProcessIdentity identity;
  std::string verified_signer_key_id;
  RetainedState::EvidenceRef evidence;
  RetainedState::RevisionRef revision;
  std::uint64_t producer_epoch{};
  std::uint64_t producer_sequence{};
  std::uint64_t prepared_boottime_ns{};
  std::size_t owned_bytes{};
  bool context_incomplete{};
};

// Single-writer receiving participant. Preparation owns graph publication and
// bounded assessment storage before replay PENDING. Admission and assessment
// completion are separate; callers must drain in order before the next frame
// if their assessment needs the just-committed current process projection.
class RuntimeReceivingParticipant final : public AdmissionParticipant {
 public:
  static constexpr std::size_t kWorkSlots = 32;
  static constexpr std::size_t kWorkByteCeiling =
      kWorkSlots * (2 * ProtoDecoder::MAX_FRAME_SIZE + sizeof(ObservationAssessmentWork));

  RuntimeReceivingParticipant(CausalDagEngine& graph, EvidenceArchive& archive,
                              RetainedState& retained);
  ~RuntimeReceivingParticipant() override;

  Status prepare_observation(const VerifiedEvidence& evidence,
      const RetainedState::EvidenceRef& reference, std::uint64_t trusted_now,
      Reservation& out) override;
  Status commit_observation(const VerifiedEvidence& evidence, Reservation reservation,
      RetainedState::RevisionRef revision) override;
  bool finalize_observation(Reservation reservation) noexcept override;
  void cancel_exec(Reservation reservation) noexcept override;
  void mark_unknown() noexcept override;

  [[nodiscard]] const ObservationAssessmentWork* next_assessment() const noexcept;
  // Only call after actual required assessment completes. Failure retains the
  // work and archive ownership and must be reported, never counted complete.
  [[nodiscard]] bool finish_assessment(bool completed) noexcept;
  [[nodiscard]] std::size_t outstanding_assessments() const noexcept;
  [[nodiscard]] std::size_t owned_work_bytes() const noexcept;
  [[nodiscard]] bool context_incomplete() const noexcept;

 private:
  CausalDagEngine& graph_;
  EvidenceArchive& archive_;
  RetainedState& retained_;
  std::array<std::unique_ptr<ObservationAssessmentWork>, kWorkSlots> work_{};
  std::unique_ptr<ObservationAssessmentWork> pending_;
  ExecProjectionReservation graph_reservation_{};
  std::uint64_t pending_token_{};
  std::size_t head_{};
  std::size_t count_{};
  std::size_t work_bytes_{};
  bool context_incomplete_{};
  bool pending_archive_pin_{};
  static bool canonical_exit_history_retained(void* owner,
      const ProcessIdentity& identity, std::uint64_t exit_ns);
};

}  // namespace kargus::assess
