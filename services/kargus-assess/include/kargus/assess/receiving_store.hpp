#pragma once

#include "kargus/assess/baseline_b0.hpp"
#include "kargus/assess/counterfactual_evaluator.hpp"
#include "kargus/assess/dag_engine.hpp"
#include "kargus/assess/evidence_archive.hpp"
#include "kargus/assess/independence.hpp"
#include "kargus/assess/local_v2_replay.hpp"
#include "kargus/assess/proto_decoder.hpp"
#include "kargus/assess/retained_state.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace kargus::assess {

// Rolling analytical window capacity reservation pool (F7 / Problem 2).
// Tracks active window target entities (bounded by kDefaultMaxWindows = 10000)
// and aggregate rolling window byte capacity (bounded by kWorkSlots * MAX_FRAME_SIZE).
class AnalyticalWindowPool {
 public:
  static constexpr std::size_t kDefaultMaxWindows = 10000;
  static constexpr std::size_t kDefaultMaxBytes = 32 * ProtoDecoder::MAX_FRAME_SIZE; // 2MB

  struct Config {
    std::size_t max_windows{kDefaultMaxWindows};
    std::size_t max_bytes{kDefaultMaxBytes};
  };

  struct Reservation {
    std::uint64_t token{0};
    std::string target{};
    std::size_t bytes{0};
    bool is_new_target{false};
    bool active{false};
  };

  enum class Status : std::uint8_t {
    kOk,
    kResourceLimit,
    kUnknown,
  };

  struct WindowEntry {
    std::string target;
    std::size_t bytes;
    std::uint64_t timestamp_ns;
  };

  AnalyticalWindowPool() : config_{} {}
  explicit AnalyticalWindowPool(Config config) : config_(config) {}

  Status prepare(std::string_view target, std::size_t estimated_bytes, Reservation& out,
                 std::uint64_t now_ns = 0) noexcept {
    if (now_ns > 0) {
      prune(now_ns);
    }
    const std::string target_str(target);
    const auto it = active_targets_.find(target_str);
    const bool exists = (it != active_targets_.end());
    if (!exists && active_targets_.size() >= config_.max_windows) {
      return Status::kResourceLimit;
    }
    if (allocated_bytes_ + in_flight_bytes_ + estimated_bytes > config_.max_bytes) {
      return Status::kResourceLimit;
    }
    bool is_new = false;
    if (!exists) {
      active_targets_.emplace(target_str, 1);
      is_new = true;
    } else {
      ++it->second;
    }
    in_flight_bytes_ += estimated_bytes;
    out.token = ++next_token_;
    out.target = target_str;
    out.bytes = estimated_bytes;
    out.is_new_target = is_new;
    out.active = true;
    return Status::kOk;
  }

  void cancel(Reservation& res) noexcept {
    if (!res.active) return;
    if (in_flight_bytes_ >= res.bytes) {
      in_flight_bytes_ -= res.bytes;
    } else {
      in_flight_bytes_ = 0;
    }
    const auto it = active_targets_.find(res.target);
    if (it != active_targets_.end()) {
      if (it->second <= 1) {
        active_targets_.erase(it);
      } else {
        --it->second;
      }
    }
    res.active = false;
  }

  void commit(Reservation& res, std::uint64_t now_ns = 0) noexcept {
    if (!res.active) return;
    if (in_flight_bytes_ >= res.bytes) {
      in_flight_bytes_ -= res.bytes;
    } else {
      in_flight_bytes_ = 0;
    }
    allocated_bytes_ += res.bytes;
    entries_.push_back({res.target, res.bytes, now_ns});
    if (now_ns > 0) {
      prune(now_ns);
    }
    res.active = false;
  }

  void prune(std::uint64_t now_ns) noexcept {
    const auto cutoff = now_ns > 5'000'000'000ULL ? now_ns - 5'000'000'000ULL : 0;
    while (!entries_.empty() && entries_.front().timestamp_ns > 0 && entries_.front().timestamp_ns < cutoff) {
      if (allocated_bytes_ >= entries_.front().bytes) {
        allocated_bytes_ -= entries_.front().bytes;
      } else {
        allocated_bytes_ = 0;
      }
      const auto it = active_targets_.find(entries_.front().target);
      if (it != active_targets_.end()) {
        if (it->second <= 1) {
          active_targets_.erase(it);
        } else {
          --it->second;
        }
      }
      entries_.pop_front();
    }
  }

  void set_capacity(std::size_t max_windows, std::size_t max_bytes) noexcept {
    config_.max_windows = max_windows;
    config_.max_bytes = max_bytes;
  }

  [[nodiscard]] std::size_t window_count() const noexcept { return active_targets_.size(); }
  [[nodiscard]] std::size_t allocated_bytes() const noexcept { return allocated_bytes_ + in_flight_bytes_; }
  [[nodiscard]] const Config& config() const noexcept { return config_; }

 private:
  Config config_;
  std::unordered_map<std::string, std::size_t> active_targets_;
  std::deque<WindowEntry> entries_;
  std::size_t allocated_bytes_{0};
  std::size_t in_flight_bytes_{0};
  std::uint64_t next_token_{1};
};

using AnalyticalWindowReservation = AnalyticalWindowPool::Reservation;

// Pre-allocated scratch arena reservation for zero-heap DAG query traversals (F5 / F7).
class DAGTraversalScratchPool {
 public:
  static constexpr std::size_t kDefaultSlots = 32;
  static constexpr std::size_t kMaxNodes = CausalDagEngine::MAX_NODE_CAPACITY;

  struct ScratchBuffer {
    std::vector<std::string_view> queue;
    std::vector<std::pair<std::string_view, size_t>> in_degrees;
    std::vector<std::string_view> visited;

    ScratchBuffer() {
      queue.resize(kMaxNodes);
      in_degrees.resize(kMaxNodes);
      visited.resize(kMaxNodes);
    }

    TraversalScratchArena arena() noexcept {
      return TraversalScratchArena(queue, in_degrees, visited);
    }
  };

  struct Reservation {
    std::uint64_t token{0};
    std::size_t slot_index{0};
    ScratchBuffer* buffer{nullptr};
    bool active{false};
  };

  enum class Status : std::uint8_t {
    kOk,
    kResourceLimit,
  };

  explicit DAGTraversalScratchPool(std::size_t slots = kDefaultSlots)
      : capacity_(slots), available_slots_(slots), buffers_(slots), in_use_(slots, false) {}

  Status prepare(Reservation& out) noexcept {
    if (available_slots_ == 0) return Status::kResourceLimit;
    for (std::size_t i = 0; i < capacity_; ++i) {
      if (!in_use_[i]) {
        in_use_[i] = true;
        --available_slots_;
        out.token = ++next_token_;
        out.slot_index = i;
        out.buffer = &buffers_[i];
        out.active = true;
        return Status::kOk;
      }
    }
    return Status::kResourceLimit;
  }

  void cancel(Reservation& res) noexcept {
    if (!res.active) return;
    if (res.slot_index < capacity_ && in_use_[res.slot_index]) {
      in_use_[res.slot_index] = false;
      ++available_slots_;
    }
    res.active = false;
    res.buffer = nullptr;
  }

  void commit(Reservation& res) noexcept {
    if (!res.active) return;
    if (res.slot_index < capacity_ && in_use_[res.slot_index]) {
      in_use_[res.slot_index] = false;
      ++available_slots_;
    }
    res.active = false;
    res.buffer = nullptr;
  }

  void set_capacity(std::size_t slots) {
    capacity_ = slots;
    buffers_.resize(slots);
    in_use_.assign(slots, false);
    available_slots_ = slots;
  }

  [[nodiscard]] std::size_t available_slots() const noexcept { return available_slots_; }
  [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }

 private:
  std::size_t capacity_{kDefaultSlots};
  std::size_t available_slots_{kDefaultSlots};
  std::vector<ScratchBuffer> buffers_;
  std::vector<bool> in_use_;
  std::uint64_t next_token_{1};
};

using DAGTraversalScratch = DAGTraversalScratchPool::Reservation;

// Pre-allocated candidate action and SCM node scratch pool (F7).
class CounterfactualReservationPool {
 public:
  static constexpr std::size_t kDefaultSlots = 32;
  static constexpr std::size_t kMaxCandidateActions = 16;

  struct ScratchBuffer {
    std::array<EvaluatedAction, kMaxCandidateActions> candidate_actions{};
    std::size_t candidate_count{0};
  };

  struct Reservation {
    std::uint64_t token{0};
    std::size_t slot_index{0};
    ScratchBuffer* buffer{nullptr};
    bool active{false};
  };

  enum class Status : std::uint8_t {
    kOk,
    kResourceLimit,
  };

  explicit CounterfactualReservationPool(std::size_t slots = kDefaultSlots)
      : capacity_(slots), available_slots_(slots), buffers_(slots), in_use_(slots, false) {}

  Status prepare(Reservation& out) noexcept {
    if (available_slots_ == 0) return Status::kResourceLimit;
    for (std::size_t i = 0; i < capacity_; ++i) {
      if (!in_use_[i]) {
        in_use_[i] = true;
        --available_slots_;
        out.token = ++next_token_;
        out.slot_index = i;
        out.buffer = &buffers_[i];
        out.active = true;
        return Status::kOk;
      }
    }
    return Status::kResourceLimit;
  }

  void cancel(Reservation& res) noexcept {
    if (!res.active) return;
    if (res.slot_index < capacity_ && in_use_[res.slot_index]) {
      in_use_[res.slot_index] = false;
      ++available_slots_;
    }
    res.active = false;
    res.buffer = nullptr;
  }

  void commit(Reservation& res) noexcept {
    if (!res.active) return;
    if (res.slot_index < capacity_ && in_use_[res.slot_index]) {
      in_use_[res.slot_index] = false;
      ++available_slots_;
    }
    res.active = false;
    res.buffer = nullptr;
  }

  void set_capacity(std::size_t slots) {
    capacity_ = slots;
    buffers_.resize(slots);
    in_use_.assign(slots, false);
    available_slots_ = slots;
  }

  [[nodiscard]] std::size_t available_slots() const noexcept { return available_slots_; }
  [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }

 private:
  std::size_t capacity_{kDefaultSlots};
  std::size_t available_slots_{kDefaultSlots};
  std::vector<ScratchBuffer> buffers_;
  std::vector<bool> in_use_;
  std::uint64_t next_token_{1};
};

using CounterfactualReservation = CounterfactualReservationPool::Reservation;

// Pre-allocated action proposal output buffer pool (F7 / Problem 4).
class ProposalReservationPool {
 public:
  static constexpr std::size_t kDefaultSlots = 32;
  static constexpr std::size_t kMaxProposals = 8;

  struct ScratchBuffer {
    std::array<ActionProposalObject, kMaxProposals> proposals{};
    std::size_t proposal_count{0};
  };

  struct Reservation {
    std::uint64_t token{0};
    std::size_t slot_index{0};
    ScratchBuffer* buffer{nullptr};
    bool active{false};
  };

  enum class Status : std::uint8_t {
    kOk,
    kResourceLimit,
  };

  explicit ProposalReservationPool(std::size_t slots = kDefaultSlots)
      : capacity_(slots), available_slots_(slots), buffers_(slots), in_use_(slots, false) {}

  Status prepare(Reservation& out) noexcept {
    if (available_slots_ == 0) return Status::kResourceLimit;
    for (std::size_t i = 0; i < capacity_; ++i) {
      if (!in_use_[i]) {
        in_use_[i] = true;
        --available_slots_;
        out.token = ++next_token_;
        out.slot_index = i;
        out.buffer = &buffers_[i];
        out.active = true;
        return Status::kOk;
      }
    }
    return Status::kResourceLimit;
  }

  void cancel(Reservation& res) noexcept {
    if (!res.active) return;
    if (res.slot_index < capacity_ && in_use_[res.slot_index]) {
      in_use_[res.slot_index] = false;
      ++available_slots_;
    }
    res.active = false;
    res.buffer = nullptr;
  }

  void commit(Reservation& res) noexcept {
    if (!res.active) return;
    if (res.slot_index < capacity_ && in_use_[res.slot_index]) {
      in_use_[res.slot_index] = false;
      ++available_slots_;
    }
    res.active = false;
    res.buffer = nullptr;
  }

  void set_capacity(std::size_t slots) {
    capacity_ = slots;
    buffers_.resize(slots);
    in_use_.assign(slots, false);
    available_slots_ = slots;
  }

  [[nodiscard]] std::size_t available_slots() const noexcept { return available_slots_; }
  [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }

 private:
  std::size_t capacity_{kDefaultSlots};
  std::size_t available_slots_{kDefaultSlots};
  std::vector<ScratchBuffer> buffers_;
  std::vector<bool> in_use_;
  std::uint64_t next_token_{1};
};

using ProposalReservation = ProposalReservationPool::Reservation;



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
  // Recovery participants additionally prove receiving-state/work commit.
  // The successful default preserves explicit existing legacy participants;
  // replay identity alone is not a durable receiver admission witness.
  virtual Status confirm_prior_admission(const VerifiedEvidence& evidence,
      const RetainedState::SignerId& signer, const LocalV2Replay::Digest& payload) const noexcept {
    (void)evidence;
    (void)signer;
    (void)payload;
    return Status::kOk;
  }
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

// Move-only unified admission reservation token coordinating multi-subsystem
// reservations (EvidenceArchive, RetainedState, AdmissionParticipant) prior to
// replay PENDING. Destructor automatically cancels held reservations if uncommitted.
class AdmitReservationToken {
 public:
  enum class RetainedKind : std::uint8_t { kNone, kExec, kExit, kLifetimes };

  struct PreparedContext {
    std::optional<VerifiedEvidence> verified_evidence{};
    RetainedState::SignerId signer_id{};
    std::string boot_id;
    std::uint64_t producer_epoch{};
    std::uint64_t producer_sequence{};
    std::array<std::uint8_t, 32> payload_hash{};
    RetainedState::EvidenceRef compact_evidence{};
    bool context_incomplete{false};
    bool replay_gap{false};
  };

  AdmitReservationToken() noexcept = default;
  ~AdmitReservationToken() noexcept { cancel(); }

  AdmitReservationToken(const AdmitReservationToken&) = delete;
  AdmitReservationToken& operator=(const AdmitReservationToken&) = delete;

  AdmitReservationToken(AdmitReservationToken&& other) noexcept
      : archive_(other.archive_),
        archive_reservation_(other.archive_reservation_),
        preview_(other.preview_),
        archive_active_(other.archive_active_),
        archive_pin_active_(other.archive_pin_active_),
        retained_(other.retained_),
        retained_kind_(other.retained_kind_),
        compact_reservation_(other.compact_reservation_),
        exit_reservation_(other.exit_reservation_),
        lifetime_reservation_(other.lifetime_reservation_),
        participant_(other.participant_),
        participant_reservation_(other.participant_reservation_),
        participant_active_(other.participant_active_),
        window_pool_(other.window_pool_),
        window_reservation_(std::move(other.window_reservation_)),
        window_active_(other.window_active_),
        traversal_pool_(other.traversal_pool_),
        traversal_scratch_(other.traversal_scratch_),
        traversal_active_(other.traversal_active_),
        counterfactual_pool_(other.counterfactual_pool_),
        counterfactual_reservation_(other.counterfactual_reservation_),
        counterfactual_active_(other.counterfactual_active_),
        proposal_pool_(other.proposal_pool_),
        proposal_reservation_(other.proposal_reservation_),
        proposal_active_(other.proposal_active_),
        context_(std::move(other.context_)) {
    other.disarm();
  }

  AdmitReservationToken& operator=(AdmitReservationToken&& other) noexcept {
    if (this != &other) {
      cancel();
      archive_ = other.archive_;
      archive_reservation_ = other.archive_reservation_;
      preview_ = other.preview_;
      archive_active_ = other.archive_active_;
      archive_pin_active_ = other.archive_pin_active_;
      retained_ = other.retained_;
      retained_kind_ = other.retained_kind_;
      compact_reservation_ = other.compact_reservation_;
      exit_reservation_ = other.exit_reservation_;
      lifetime_reservation_ = other.lifetime_reservation_;
      participant_ = other.participant_;
      participant_reservation_ = other.participant_reservation_;
      participant_active_ = other.participant_active_;
      window_pool_ = other.window_pool_;
      window_reservation_ = std::move(other.window_reservation_);
      window_active_ = other.window_active_;
      traversal_pool_ = other.traversal_pool_;
      traversal_scratch_ = other.traversal_scratch_;
      traversal_active_ = other.traversal_active_;
      counterfactual_pool_ = other.counterfactual_pool_;
      counterfactual_reservation_ = other.counterfactual_reservation_;
      counterfactual_active_ = other.counterfactual_active_;
      proposal_pool_ = other.proposal_pool_;
      proposal_reservation_ = other.proposal_reservation_;
      proposal_active_ = other.proposal_active_;
      context_ = std::move(other.context_);
      other.disarm();
    }
    return *this;
  }

  void set_archive_reservation(EvidenceArchive& archive,
                               EvidenceArchive::Reservation reservation,
                               EvidenceArchive::ArchiveRef preview) noexcept {
    archive_ = &archive;
    archive_reservation_ = reservation;
    preview_ = preview;
    archive_active_ = true;
  }

  void set_compact_reservation(RetainedState& retained,
                               RetainedState::Reservation reservation) noexcept {
    retained_ = &retained;
    retained_kind_ = RetainedKind::kExec;
    compact_reservation_ = reservation;
  }

  void set_exit_reservation(RetainedState& retained,
                            RetainedState::ExitReservation reservation) noexcept {
    retained_ = &retained;
    retained_kind_ = RetainedKind::kExit;
    exit_reservation_ = reservation;
  }

  void set_lifetimes_reservation(RetainedState& retained,
                                 RetainedState::LifetimeReservation reservation) noexcept {
    retained_ = &retained;
    retained_kind_ = RetainedKind::kLifetimes;
    lifetime_reservation_ = reservation;
  }

  void set_participant_reservation(AdmissionParticipant& participant,
                                   AdmissionParticipant::Reservation reservation) noexcept {
    participant_ = &participant;
    participant_reservation_ = reservation;
    participant_active_ = true;
  }

  void set_window_reservation(AnalyticalWindowPool& pool,
                              AnalyticalWindowReservation reservation) noexcept {
    window_pool_ = &pool;
    window_reservation_ = std::move(reservation);
    window_active_ = true;
  }

  void set_traversal_scratch(DAGTraversalScratchPool& pool,
                             DAGTraversalScratch scratch) noexcept {
    traversal_pool_ = &pool;
    traversal_scratch_ = scratch;
    traversal_active_ = true;
  }

  void set_counterfactual_reservation(CounterfactualReservationPool& pool,
                                      CounterfactualReservation reservation) noexcept {
    counterfactual_pool_ = &pool;
    counterfactual_reservation_ = reservation;
    counterfactual_active_ = true;
  }

  void set_proposal_reservation(ProposalReservationPool& pool,
                                ProposalReservation reservation) noexcept {
    proposal_pool_ = &pool;
    proposal_reservation_ = reservation;
    proposal_active_ = true;
  }

  void set_archive_pin_active(bool active) noexcept { archive_pin_active_ = active; }
  void set_context(PreparedContext ctx) noexcept { context_ = std::move(ctx); }

  bool cancel() noexcept;
  void disarm() noexcept;

  [[nodiscard]] bool is_valid() const noexcept {
    return archive_active_ || retained_kind_ != RetainedKind::kNone ||
           participant_active_ || window_active_ || traversal_active_ ||
           counterfactual_active_ || proposal_active_;
  }
  [[nodiscard]] bool has_archive() const noexcept { return archive_active_; }
  [[nodiscard]] bool has_retained() const noexcept { return retained_kind_ != RetainedKind::kNone; }
  [[nodiscard]] bool has_participant() const noexcept { return participant_active_; }
  [[nodiscard]] bool has_window() const noexcept { return window_active_; }
  [[nodiscard]] bool has_traversal_scratch() const noexcept { return traversal_active_; }
  [[nodiscard]] bool has_counterfactual() const noexcept { return counterfactual_active_; }
  [[nodiscard]] bool has_proposal() const noexcept { return proposal_active_; }

  [[nodiscard]] RetainedKind retained_kind() const noexcept { return retained_kind_; }
  [[nodiscard]] const EvidenceArchive::Reservation& archive_reservation() const noexcept { return archive_reservation_; }
  [[nodiscard]] const EvidenceArchive::ArchiveRef& preview() const noexcept { return preview_; }
  [[nodiscard]] const RetainedState::Reservation& compact_reservation() const noexcept { return compact_reservation_; }
  [[nodiscard]] const RetainedState::ExitReservation& exit_reservation() const noexcept { return exit_reservation_; }
  [[nodiscard]] const RetainedState::LifetimeReservation& lifetime_reservation() const noexcept { return lifetime_reservation_; }
  [[nodiscard]] const AdmissionParticipant::Reservation& participant_reservation() const noexcept { return participant_reservation_; }
  [[nodiscard]] const AnalyticalWindowReservation& window_reservation() const noexcept { return window_reservation_; }
  [[nodiscard]] const DAGTraversalScratch& traversal_scratch() const noexcept { return traversal_scratch_; }
  [[nodiscard]] DAGTraversalScratch& traversal_scratch() noexcept { return traversal_scratch_; }
  [[nodiscard]] const CounterfactualReservation& counterfactual_reservation() const noexcept { return counterfactual_reservation_; }
  [[nodiscard]] const ProposalReservation& proposal_reservation() const noexcept { return proposal_reservation_; }
  [[nodiscard]] const PreparedContext& context() const noexcept { return context_; }
  [[nodiscard]] PreparedContext& context() noexcept { return context_; }

 private:
  EvidenceArchive* archive_{nullptr};
  EvidenceArchive::Reservation archive_reservation_{};
  EvidenceArchive::ArchiveRef preview_{};
  bool archive_active_{false};
  bool archive_pin_active_{false};

  RetainedState* retained_{nullptr};
  RetainedKind retained_kind_{RetainedKind::kNone};
  RetainedState::Reservation compact_reservation_{};
  RetainedState::ExitReservation exit_reservation_{};
  RetainedState::LifetimeReservation lifetime_reservation_{};

  AdmissionParticipant* participant_{nullptr};
  AdmissionParticipant::Reservation participant_reservation_{};
  bool participant_active_{false};

  AnalyticalWindowPool* window_pool_{nullptr};
  AnalyticalWindowReservation window_reservation_{};
  bool window_active_{false};

  DAGTraversalScratchPool* traversal_pool_{nullptr};
  DAGTraversalScratch traversal_scratch_{};
  bool traversal_active_{false};

  CounterfactualReservationPool* counterfactual_pool_{nullptr};
  CounterfactualReservation counterfactual_reservation_{};
  bool counterfactual_active_{false};

  ProposalReservationPool* proposal_pool_{nullptr};
  ProposalReservation proposal_reservation_{};
  bool proposal_active_{false};

  PreparedContext context_{};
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
  // Two-phase unified admission reservation protocol (Task 3.7 / F7).
  // Prepares all multi-subsystem reservations before PENDING without consuming replay identity.
  Outcome prepare_admission(std::span<const std::uint8_t> signed_envelope,
                            std::uint64_t trusted_now_boottime_ns,
                            AdmitReservationToken& out_token,
                            Receipt& receipt,
                            bool exec_only = false);
  // Commits the move-only admission plan with fail-stop semantics on unexpected error.
  Outcome commit_admission(AdmitReservationToken token,
                           std::uint64_t trusted_now_boottime_ns,
                           Receipt& receipt);
  // Coordinates release of compact revisions' owned archive pins before the
  // archive FIFO can reclaim those exact immutable records.
  ReclaimResult reclaim(std::uint64_t trusted_now_boottime_ns);

  AnalyticalWindowPool& window_pool() noexcept { return window_pool_; }
  const AnalyticalWindowPool& window_pool() const noexcept { return window_pool_; }
  DAGTraversalScratchPool& traversal_pool() noexcept { return traversal_pool_; }
  const DAGTraversalScratchPool& traversal_pool() const noexcept { return traversal_pool_; }
  CounterfactualReservationPool& counterfactual_pool() noexcept { return counterfactual_pool_; }
  const CounterfactualReservationPool& counterfactual_pool() const noexcept { return counterfactual_pool_; }
  ProposalReservationPool& proposal_pool() noexcept { return proposal_pool_; }
  const ProposalReservationPool& proposal_pool() const noexcept { return proposal_pool_; }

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
  AnalyticalWindowPool window_pool_{};
  DAGTraversalScratchPool traversal_pool_{};
  CounterfactualReservationPool counterfactual_pool_{};
  ProposalReservationPool proposal_pool_{};
  bool pending_{};
};

}  // namespace kargus::assess
