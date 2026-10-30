#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

namespace kargus::assess {

// Compact, bounded history for process lifetimes. The owner is single-writer;
// readers must use the owning service's synchronization boundary. Pin/release
// are trusted coordinator operations: callers must release only pins they own.
class RetainedState {
 public:
  static constexpr std::size_t kBootIdBytes = 16;
  static constexpr std::size_t kCgroupIdBytes = 16;
  static constexpr std::size_t kMaxResourceBytes = 512;
  static constexpr std::size_t kMaxSignerDomains = 32;
  static constexpr std::size_t kMaxIndexProbes = 64;
  static constexpr std::uint64_t kRequiredRetentionNs = 60'000'000'000ULL;
  using SignerId = std::array<std::uint8_t, 32>;
  using CheckpointWrite = bool (*)(void* context, std::span<const std::uint8_t> bytes);
  using CheckpointRead = bool (*)(void* context, std::span<std::uint8_t> bytes);

  struct Anchor {
    std::array<std::uint8_t, kBootIdBytes> host_boot_id{};
    std::array<std::uint8_t, kCgroupIdBytes> cgroup_id{};
    std::uint64_t birth_boottime_ns{};
    std::uint32_t host_pid{};
    std::uint64_t mount_namespace_id{};
    friend bool operator==(const Anchor&, const Anchor&) = default;
  };

  struct Config {
    std::array<std::uint8_t, kBootIdBytes> local_boot_id{};
    std::size_t lifetime_capacity{};
    std::size_t revision_capacity{};
    std::size_t resource_capacity{};
    std::size_t signer_capacity{32};
    std::size_t reclaim_scan_budget{256};
    std::size_t reclaim_revision_budget{256};
    // Supply a per-instance secret from the trusted owner. The all-zero key is
    // accepted only when test_only_allow_zero_index_key is explicitly set.
    std::array<std::uint8_t, 32> index_hash_key{};
    bool test_only_allow_zero_index_key{};
  };

  enum class Status : std::uint8_t {
    kOk,
    kDuplicate,
    kResourceLimit,
    kIncomplete,
    kInvalidCausality,
    kWrongBoot,
    kClockRollback,
    kStaleReference,
    kNotFound,
    kInvalidReservation,
    kPinned,
    kFutureTimestamp,
    kConflict,
  };

  enum class PinKind : std::uint8_t {
    kConflict,
    kDependency,
    kProposalProof,
    kCount,
  };

  struct EvidenceRef {
    std::uint64_t append_log_offset{};
    std::uint64_t archive_generation{};
    std::uint32_t length{};
    std::uint32_t reserved{};
    std::uint64_t producer_epoch{};
    std::uint64_t sequence{};
    // BLAKE3 of the exact archived signed-envelope bytes, not the payload digest.
    std::array<std::uint8_t, 32> digest{};
  };

  struct RevisionRef {
    std::uint32_t slot{};
    std::uint32_t reserved{};
    std::uint64_t generation{};
  };

  struct ExecInput {
    Anchor anchor{};
    std::string_view resource_key;
    std::uint64_t observed_boottime_ns{};
    EvidenceRef evidence{};
    SignerId signer_id{};
    // Set only when the coordinator owns one external archive pin for this ref.
    bool archive_reference_owned{};
    // Sticky observation-level incompleteness (for example, a partial parent hint).
    bool context_incomplete{};
  };

  using EvidenceReleaseCallback = bool (*)(void* context,
                                            const EvidenceRef& evidence) noexcept;

  // One in-flight reservation is supported. prepare_exec does not publish an
  // identity; commit_exec publishes the lifetime and immutable revision as one
  // operation. cancel_exec releases the reservation without changing state.
  struct Reservation {
    std::uint64_t token{};
  };

  // Separate reservation type prevents an execution token from committing an
  // exit transition, even when callers accidentally mix transaction handles.
  struct ExitReservation {
    std::uint64_t token{};
  };

  struct LifetimeObservation {
    Anchor anchor{};
    std::uint64_t observed_boottime_ns{};
  };

  struct LifetimeReservation {
    std::uint64_t token{};
  };

  struct RevisionView {
    Anchor anchor{};
    EvidenceRef evidence{};
    SignerId signer_id{};
    std::string_view resource_key;
    std::uint64_t observed_boottime_ns{};
    std::uint64_t generation{};
  };

  struct OwnedRevisionView {
    RevisionRef ref{};
    RevisionView revision{};
    bool archive_reference_owned{};
    bool reclaiming{};
  };
  using OwnedRevisionVisitor = bool (*)(void* context,
                                        const OwnedRevisionView& revision) noexcept;
  using OwnedEvidenceReleaseCallback = bool (*)(void* context, RevisionRef revision,
                                                const EvidenceRef& evidence) noexcept;

  // Read-only snapshot copied from one fixed lifetime slot. Pin counts are
  // lifetime aggregates, so the coordinator can gate redundant projection
  // retirement without adding persistent per-lifetime state.
  struct LifetimeView {
    Anchor anchor{};
    RevisionRef latest_revision{};
    std::uint64_t generation{};
    std::uint64_t latest_observed_boottime_ns{};
    std::uint64_t verified_exit_boottime_ns{};
    std::array<std::uint16_t, static_cast<std::size_t>(PinKind::kCount)> pin_counts{};
    bool has_latest_revision{};
    bool has_verified_exit{};
    bool context_incomplete{};
    bool reclaiming{};
  };

  explicit RetainedState(const Config& config);
  ~RetainedState();
  // Returns the exact arena/index allocation profile without allocating.
  // Invalid configurations or size arithmetic overflow return no value.
  static std::optional<std::size_t> required_allocation_bytes(const Config& config) noexcept;
  RetainedState(const RetainedState&) = delete;
  RetainedState& operator=(const RetainedState&) = delete;

  // trusted_now_boottime_ns is sampled by the trusted coordinator immediately
  // before this call; future event timestamps are refused before reservation.
  Status prepare_exec(const ExecInput& input, std::uint64_t trusted_now_boottime_ns,
                      Reservation& out);
  Status commit_exec(Reservation reservation, RevisionRef& out);
  Status cancel_exec(Reservation reservation);
  // Reserves one target lifetime or an atomic parent/child pair from verified
  // observations. The reservation owns all required slots and index buckets;
  // commit publishes them without dynamic allocation. These records have no
  // exec revision and keep an explicit incomplete-prior-context marker.
  Status prepare_lifetimes(std::span<const LifetimeObservation> observations,
                           std::uint64_t trusted_now_boottime_ns,
                           bool& context_incomplete, LifetimeReservation& out);
  Status commit_lifetimes(LifetimeReservation reservation);
  Status cancel_lifetimes(LifetimeReservation reservation);
  // The returned resource_key view remains valid until its revision is reclaimed.
  Status resolve(RevisionRef ref, RevisionView& out) const;
  // Returns the exact current tail revision; partial reclamation is incomplete.
  Status latest_revision(const Anchor& anchor, RevisionRef& out) const;
  // Reports the sticky incomplete-prior-context marker independently of whether
  // an execution revision has since been attached to this lifetime.
  Status lifetime_context_incomplete(const Anchor& anchor, bool& out) const;
  // Inspects known lifetimes without allocating or changing their retention
  // state. Known non-exec lifetimes return kOk with context_incomplete set and
  // has_latest_revision false; no synthetic execution revision is created.
  Status inspect_lifetime(const Anchor& anchor, LifetimeView& out) const;
  // Versioned canonical little-endian streaming snapshot. Callbacks must copy
  // exactly the requested bytes. Checkpoints contain no index hash key; lookup
  // indexes are rebuilt under this instance's key during restore.
  Status write_checkpoint(CheckpointWrite write, void* context) const;
  Status restore_checkpoint(CheckpointRead read, void* context);
  std::size_t checkpoint_bytes() const noexcept;
  // Cold coordinator check: decoded observations and exits are bounded by the
  // internal observation floor; reclamation has a separate monotonic floor.
  std::uint64_t recovery_time_floor() const noexcept;
  // Exit preparation reserves the single transaction slot without publishing an
  // exit. The coordinator commits only after all lifecycle participants prepare.
  Status prepare_exit(const Anchor& anchor, std::uint64_t verified_exit_boottime_ns,
                      std::uint64_t trusted_now_boottime_ns,
                      bool actual_exit_verified, ExitReservation& out);
  Status commit_exit(ExitReservation reservation);
  Status cancel_exit(ExitReservation reservation);
  // Convenience transaction for callers that do not need an external preflight.
  Status mark_exit(const Anchor& anchor, std::uint64_t verified_exit_boottime_ns,
                   std::uint64_t trusted_now_boottime_ns, bool actual_exit_verified);
  Status pin(RevisionRef ref, PinKind kind);
  Status release(RevisionRef ref, PinKind kind);
  // Reclaims at most the configured lifetime scans and revision nodes per call.
  // Partial revision-chain cleanup retains its anchor until the chain is empty.
  // Only actual-exit lifetimes older than the required BOOTTIME age are eligible.
  // A clock rollback is a no-op and is reported by last_reclaim_status().
  std::size_t reclaim(std::uint64_t now_boottime_ns);
  // Owned archive references are released before each revision is removed.
  // Missing or failed release callbacks veto that revision's reclamation.
  std::size_t reclaim(std::uint64_t now_boottime_ns,
                      EvidenceReleaseCallback release_evidence, void* context);
  // Bounded read-only enumeration includes revisions in a partial reclaiming
  // chain. The visitor receives exact slot/generation identity and whether the
  // retained revision owns an external archive reference.
  Status visit_owned_revisions(OwnedRevisionVisitor visitor, void* context) const;
  // Compatible exact-reference variant for owner ledgers. A failed/missing
  // release callback vetoes reclamation of that revision.
  std::size_t reclaim_owned(std::uint64_t now_boottime_ns,
                            OwnedEvidenceReleaseCallback release_evidence,
                            void* context);
  Status last_reclaim_status() const noexcept;
  std::size_t last_reclaim_revision_work() const noexcept;

  std::size_t allocated_bytes() const noexcept;
  std::size_t live_lifetimes() const noexcept;
  std::size_t live_revisions() const noexcept;

 private:
  std::size_t reclaim_impl(std::uint64_t now_boottime_ns,
                           EvidenceReleaseCallback release_evidence,
                           OwnedEvidenceReleaseCallback release_owned_evidence,
                           void* context);
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

static_assert(sizeof(RetainedState::Anchor) == 56,
              "canonical process anchor must remain the full five-part tuple");
static_assert(offsetof(RetainedState::Anchor, mount_namespace_id) == 48,
              "mount namespace identity must retain all 64 bits");

}  // namespace kargus::assess
