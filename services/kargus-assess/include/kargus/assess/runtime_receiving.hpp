#pragma once

#include "kargus/assess/receiving_store.hpp"

#include <array>
#include <memory>
#include <optional>
#include <span>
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
  using WorkCheckpointWrite = bool (*)(void*, std::span<const std::uint8_t>);
  using WorkCheckpointRead = bool (*)(void*, std::span<std::uint8_t>);
  using VerifyArchived = bool (*)(void*, std::span<const std::uint8_t>,
                                   std::optional<VerifiedEvidence>&);
  using VerifyArchivedIdentity = bool (*)(void*, std::span<const std::uint8_t>,
      std::string_view expected_key_id, std::optional<VerifiedEvidence>&);
  using WorkVisitor = bool (*)(void*, const ObservationAssessmentWork&) noexcept;
  enum class WorkCheckpointStatus : std::uint8_t {
    kOk,
    kBusy,
    kInvalid,
    kCorrupt,
    kResourceLimit,
    kAllocationFailure,
    kStaleReference,
    kUnknown,
  };
  struct RestoreReservation {
    std::uint64_t token{};
    std::uint64_t instance{};
  };
  // Only the recovery coordinator may prove that this exact frame's work
  // ownership has already been durably released. This permits private replay
  // of that historical work without reacquiring an archive pin.
  class CommittedReleaseProof {
    friend class ReceiverCheckpoint;
    friend class RuntimeReceivingParticipant;
    CommittedReleaseProof(RestoreReservation restore, EvidenceArchive::ArchiveRef reference)
        : restore_(restore), reference_(reference) {}
    RestoreReservation restore_;
    EvidenceArchive::ArchiveRef reference_;
  };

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
  // Durable admission keeps an acquired pin after an uncertain graph commit.
  Status commit_observation_preserving_ownership(const VerifiedEvidence&, Reservation,
      RetainedState::RevisionRef);
  bool finalize_observation(Reservation reservation) noexcept override;
  void cancel_exec(Reservation reservation) noexcept override;
  void mark_unknown() noexcept override;
  // An acquired pin with an unresolved durable transaction cannot be released
  // by ordinary cancellation/destruction or published as completed admission.
  // The coordinator must stop admission and recover its exact ownership.
  [[nodiscard]] bool preserve_uncertain_ownership(Reservation reservation) noexcept;

  [[nodiscard]] const ObservationAssessmentWork* next_assessment() const noexcept;
  // Only call after actual required assessment completes. Failure retains the
  // work and archive ownership and must be reported, never counted complete.
  [[nodiscard]] bool finish_assessment(bool completed) noexcept;
  [[nodiscard]] std::size_t outstanding_assessments() const noexcept;
  [[nodiscard]] std::size_t owned_work_bytes() const noexcept;
  [[nodiscard]] bool context_incomplete() const noexcept;

  [[nodiscard]] WorkCheckpointStatus work_checkpoint_bytes(
      std::uint64_t encoded_limit, std::uint64_t& bytes) const noexcept;
  [[nodiscard]] WorkCheckpointStatus write_work_checkpoint(
      std::uint64_t snapshot_boottime_ns, WorkCheckpointWrite callback,
      void* context, std::uint64_t encoded_limit) const;
  [[nodiscard]] WorkCheckpointStatus prepare_work_restore(
      WorkCheckpointRead callback, void* context, std::uint64_t exact_encoded_bytes,
      std::uint64_t validated_now_boottime_ns, std::span<std::uint8_t> frame_scratch,
      VerifyArchived verifier, void* verifier_context, RestoreReservation& out);
  [[nodiscard]] WorkCheckpointStatus prepare_work_restore(
      WorkCheckpointRead callback, void* context, std::uint64_t exact_encoded_bytes,
      std::uint64_t validated_now_boottime_ns, std::span<std::uint8_t> frame_scratch,
      VerifyArchivedIdentity verifier, void* verifier_context, RestoreReservation& out);
  // Append recovered admitted work to a token-bound hidden FIFO. Existing
  // archive ownership is validated, never incremented or released here.
  [[nodiscard]] WorkCheckpointStatus restore_admitted_work(RestoreReservation,
      const VerifiedEvidence&, const RetainedState::EvidenceRef&,
      RetainedState::RevisionRef, uint64_t original_prepared_boottime_ns,
      const CommittedReleaseProof* released = nullptr);
  // Cold, read-only reconciliation. A prepared token visits hidden FIFO state;
  // without one, only published work is visible. No ownership changes occur.
  [[nodiscard]] WorkCheckpointStatus visit_work(WorkVisitor, void*,
      const RestoreReservation* prepared = nullptr) const noexcept;
  [[nodiscard]] WorkCheckpointStatus commit_work_restore(RestoreReservation reservation) noexcept;
  [[nodiscard]] WorkCheckpointStatus cancel_work_restore(RestoreReservation reservation) noexcept;

 private:
  friend class RuntimeReceivingParticipantTestPeer;
  // Cold historical view construction reuses projection preparation without
  // acquiring archive ownership or publishing assessment work.
  friend class ReceiverCheckpoint;
  // Bookkeeping only, after the coordinator validates committed completion,
  // exact owner release and the final archive pin count. Never unpins again.
  // A restore token selects unpublished FIFO state; no token selects live work.
  WorkCheckpointStatus retire_work_after_owner_release(
      const ObservationAssessmentWork* expected,
      const RestoreReservation* restored = nullptr) noexcept;
  Status prepare_work(const VerifiedEvidence&, const RetainedState::EvidenceRef&, uint64_t, Reservation&, bool restoring);
  Status commit_prepared(const VerifiedEvidence&, Reservation, RetainedState::RevisionRef, bool preserve);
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
  bool pending_owner_uncertain_{};
  bool restore_active_{};
  bool restore_context_incomplete_{};
  std::uint64_t restore_instance_{};
  std::uint64_t next_restore_token_{1};
  std::uint64_t restore_token_{};
  std::size_t restore_staged_count_{};
  std::size_t restore_staged_bytes_{};
  static bool canonical_exit_history_retained(void* owner,
      const ProcessIdentity& identity, std::uint64_t exit_ns);
};

}  // namespace kargus::assess
