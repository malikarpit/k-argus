#pragma once

#include "kargus/assess/evidence_archive.hpp"
#include "kargus/assess/retained_state.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>

namespace kargus::assess {

// Bounded Zone 2 ownership inventory. RetainedState archive-owned revisions
// are implicit named owners; this arena stores only additional explicit owners.
class ReceivingOwners {
 public:
  using OwnerId = std::array<std::uint8_t, 32>;
  using Digest = std::array<std::uint8_t, 32>;
  using CheckpointWrite = RetainedState::CheckpointWrite;
  using CheckpointRead = RetainedState::CheckpointRead;

  enum class OwnerKind : std::uint8_t {
    kNone = 0,
    kRetainedRevision,
    kAssessmentWork,
    kConflict,
    kDependency,
    kProposalProof,
  };
  enum class Status : std::uint8_t {
    kOk,
    kDuplicate,
    kConflict,
    kResourceLimit,
    kIncomplete,
    kInvalid,
    kWrongBoot,
    kStaleReference,
    kNotFound,
    kInvalidReservation,
    kPinned,
  };

  struct Config {
    std::array<std::uint8_t, RetainedState::kBootIdBytes> boot_id{};
    // These capacities are frozen from a measured owner profile; there is no
    // eviction or runtime growth when any pool is exhausted.
    std::size_t owner_capacity{};
    std::size_t revision_claim_capacity{};
    std::size_t detached_claim_capacity{};
    std::array<std::uint8_t, 32> index_hash_key{};
    bool test_only_allow_zero_index_key{};
  };

  struct ClaimInput {
    // Supplied by the already-verified receiving boundary. This inventory
    // binds ownership and never authenticates the envelope itself.
    EvidenceArchive::ArchiveRef archive{};
    std::optional<RetainedState::RevisionRef> revision;
    RetainedState::SignerId signer_id{};
    std::uint64_t producer_epoch{};
    std::uint64_t producer_sequence{};
    Digest payload_digest{};
  };

  struct ClaimView {
    EvidenceArchive::ArchiveRef archive{};
    std::optional<RetainedState::RevisionRef> revision;
    RetainedState::SignerId signer_id{};
    std::uint64_t producer_epoch{};
    std::uint64_t producer_sequence{};
    Digest payload_digest{};
    bool payload_digest_available{};
  };

  struct Reservation {
    std::uint64_t token{};
    std::uint64_t instance{};
  };
  struct OwnerHandle {
    std::uint32_t slot{};
    std::uint32_t reserved{};
    std::uint64_t generation{};
    std::uint64_t instance{};
  };
  struct OwnerView {
    OwnerKind kind{OwnerKind::kNone};
    OwnerId id{};
    OwnerHandle handle{};
    ClaimView claim{};
    bool implicit_canonical{};
  };

  using ReleaseGuard = bool (*)(void* context, const OwnerView& owner) noexcept;
  using OwnerVisitor = bool (*)(void* context, const OwnerView& owner) noexcept;
  // Cold coordinator-only validation of a proved, not-yet-applied pin plan.
  // This read-only view never changes archive metadata or releases ownership.
  using ArchivePinView = bool (*)(void* context,
      const EvidenceArchive::RecordView& record, std::uint32_t& pins) noexcept;

  explicit ReceivingOwners(RetainedState& retained, const Config& config);
  ~ReceivingOwners();
  ReceivingOwners(const ReceivingOwners&) = delete;
  ReceivingOwners& operator=(const ReceivingOwners&) = delete;

  static std::optional<std::size_t> required_allocation_bytes(
      const Config& config) noexcept;
  std::size_t allocated_bytes() const noexcept;
  Status status() const noexcept;

  Status prepare_acquire(OwnerKind kind, const OwnerId& id,
                         const ClaimInput& claim, Reservation& out);
  Status commit_acquire(Reservation reservation, OwnerHandle& out);
  Status prepare_release(OwnerHandle handle, ReleaseGuard guard, void* context,
                        Reservation& out);
  Status commit_release(Reservation reservation);
  Status cancel(Reservation reservation);
  Status resolve(OwnerHandle handle, OwnerView& out) const;
  // Resolve a durable named identity to a handle in this restored instance.
  Status find_named(OwnerKind kind, const OwnerId& id, OwnerView& out) const;
  Status visit_named(OwnerVisitor visitor, void* context) const;
  // O(retained revision capacity + explicit owner capacity). Emits implicit
  // RetainedState archive owners and explicit named owners, without payload
  // copies or signature verification.
  Status visit_archive_owners(OwnerVisitor visitor, void* context) const;
  Status expected_pin_count(const EvidenceArchive::ArchiveRef& reference,
                            std::uint32_t& out) const;
  // Cold restoration check, without changing ownership or archive pins.
  // Scratch is bounded by the caller's frozen profile; its allocated array
  // bytes are reported separately from allocator overhead and process RSS.
  // This checks exact references/counts, not signatures or completed work.
  Status reconcile_archive(const EvidenceArchive& archive,
      std::size_t scratch_byte_limit, std::size_t& scratch_bytes,
      ArchivePinView pin_view = nullptr, void* pin_view_context = nullptr) const;

  static OwnerId canonical_retained_owner_id(
      const std::array<std::uint8_t, RetainedState::kBootIdBytes>& boot_id,
      RetainedState::RevisionRef revision) noexcept;

  Status write_checkpoint(CheckpointWrite write, void* context) const;
  Status restore_checkpoint(CheckpointRead read, void* context);
  std::size_t checkpoint_bytes() const noexcept;
  std::size_t live_owners() const noexcept;
  std::size_t live_claims() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace kargus::assess
