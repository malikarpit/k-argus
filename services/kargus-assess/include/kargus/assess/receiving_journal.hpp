#pragma once

#include "kargus/assess/evidence_archive.hpp"
#include "kargus/assess/retained_state.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <string>

namespace kargus::assess {

// Receiver-private process-restart log. This records ownership and separate
// admission/assessment boundaries; it neither verifies evidence nor grants
// authority. Checkpoint guards belong to the trusted receiving coordinator.
// An interrupted append is UNKNOWN, never an automatically committed record.
// Power-loss durability is outside this component's contract.
class ReceivingJournal {
 public:
  using Digest = std::array<std::uint8_t, 32>;
  enum class Format : std::uint32_t { kLegacy = 1, kRecovery = 2 };
  static constexpr std::size_t kKeyFragmentBytes = 120;
  static constexpr std::uint32_t kMaxKeyIdBytes = 65536;
  struct Config {
    std::string absolute_path;
    std::array<std::uint8_t, 16> boot_id{};
    std::uint32_t record_capacity{};
    Format format{Format::kLegacy};
  };
  enum class Status {
    kOk, kInvalid, kUnauthorized, kBusy, kResourceLimit, kCorrupt,
    kWrongBoot, kUnknown, kStaleReference, kIoError,
  };
  enum class Kind : std::uint8_t {
    kAdmissionPending = 1, kAdmissionCommitted, kAssessmentPending,
    kAssessmentComplete, kOwnerAcquire, kOwnerRelease, kAdmissionUnknown,
    kHistoricalKeyFragment, kAdmissionCancelled,
    kAssessmentResultFragment, kAssessmentResultCommitted,
    kOwnerPinsTransition,
  };
  enum class Owner : std::uint8_t {
    kNone = 0, kRetainedRevision, kAssessmentWork, kConflict, kDependency,
    kProposalProof,
  };
  struct Entry {
    Kind kind{Kind::kAdmissionPending};
    Owner owner{Owner::kNone};
    std::uint64_t transaction{};
    EvidenceArchive::ArchiveRef evidence{};
    RetainedState::RevisionRef revision{};
    Digest signer{};
    std::uint64_t producer_epoch{}, producer_sequence{}, observed_boottime_ns{};
    Digest payload_digest{}, owner_id{};
    // Historical admission facts, never current enrollment or authority.
    // The original selected key ID is reconstructed from complete bounded
    // fragments; no hash is treated as a reversible key identity encoding.
    struct AdmissionFacts {
      Digest policy{}, configuration{}, model{}, public_key{};
      std::uint64_t prepared_boottime_ns{};
      std::uint32_t ingress_uid{};
      std::uint32_t key_id_bytes{}, fragment_offset{}, fragment_length{};
      std::array<std::uint8_t,kKeyFragmentBytes> fragment{};
      friend bool operator==(const AdmissionFacts&,const AdmissionFacts&)=default;
    } facts;
    // Recovery-format result payloads share the on-disk tagged payload region,
    // but have distinct typed fields and never masquerade as key identities.
    struct ResultFragment {
      std::uint32_t encoded_bytes{}, offset{}, length{};
      std::array<std::uint8_t,kKeyFragmentBytes> bytes{};
      friend bool operator==(const ResultFragment&,const ResultFragment&)=default;
    } result_fragment;
    struct ResultCompletion {
      std::uint32_t encoded_bytes{}, fragments{};
      Digest record_digest{}, prior_context_digest{}, next_context_digest{};
      std::uint64_t completed_boottime_ns{};
      friend bool operator==(const ResultCompletion&,const ResultCompletion&)=default;
    } result_completion;
    // A committed pin-change decision, not proof that it has been applied.
    // The coordinator validates the cause, exact owner/claim and complete
    // same-archive chain before reconciling pins against a recovery cut.
    struct PinTransition {
      enum class Operation : std::uint32_t { kNone = 0, kAcquire, kRelease, kReclaim };
      Operation operation{Operation::kNone};
      std::uint32_t expected_pins{}, resulting_pins{};
      std::uint64_t cause_sequence{}, previous_sequence{}, transition_boottime_ns{};
      Digest cause_digest{};
      friend bool operator==(const PinTransition&,const PinTransition&)=default;
    } pin_transition;
  };
  // Process-local handle; the instance domain prevents object-replacement alias.
  struct Reservation { std::uint64_t token{}, instance{}; };
  using CheckpointGuard = bool (*)(void*, std::uint64_t cut,
                                   const Digest& checkpoint_digest) noexcept;
  static constexpr std::uint64_t kRecordBytes = 256;
  static constexpr std::uint64_t kRecoveryRecordBytes = 512;
  static constexpr std::uint64_t kHeaderBytes = 256;

  explicit ReceivingJournal(const Config& config);
  ~ReceivingJournal();
  ReceivingJournal(const ReceivingJournal&) = delete;
  ReceivingJournal& operator=(const ReceivingJournal&) = delete;

  Status status() const noexcept;
  Format format() const noexcept;
  Status recovery_status() const noexcept;
  // Reserve the complete transition's records before consuming replay identity.
  // There is one active reservation. append never allocates another payload.
  Status reserve(std::uint32_t records, Reservation& out) noexcept;
  Status append(Reservation reservation, const Entry& entry,
                std::uint64_t& committed_sequence) noexcept;
  Status cancel(Reservation reservation) noexcept;
  Status read(std::uint64_t sequence, Entry& out) const noexcept;
  // The guard must validate an actually committed checkpoint containing every
  // live owner and unfinished work through cut. Capacity never auto-evicts.
  Status compact(std::uint64_t cut, const Digest& checkpoint_digest,
                 CheckpointGuard guard, void* context) noexcept;
  std::uint64_t first_sequence() const noexcept;
  std::uint64_t next_sequence() const noexcept;
  std::uint64_t checkpoint_cut() const noexcept;
  Digest checkpoint_digest() const noexcept;
  std::uint64_t file_byte_ceiling() const noexcept;
  std::size_t resident_metadata_bytes() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace kargus::assess
