#include "kargus/assess/receiving_owners.hpp"

#include "blake3.h"

#include <algorithm>
#include <atomic>
#include <limits>
#include <new>
#include <stdexcept>

namespace kargus::assess {
namespace {

constexpr std::uint32_t kEmpty = 0;
constexpr std::uint32_t kTombstone = std::numeric_limits<std::uint32_t>::max();
constexpr std::size_t kMaxProbes = 64;
constexpr std::array<std::uint8_t, 8> kCheckpointMagic{'K','O','W','N','E','R','S','1'};
constexpr std::uint32_t kCheckpointVersion = 1;
std::atomic<std::uint64_t> g_instance_counter{1};

std::uint64_t next_instance() noexcept {
  auto value = g_instance_counter.load(std::memory_order_relaxed);
  while (value != 0 && value != UINT64_MAX) {
    if (g_instance_counter.compare_exchange_weak(value, value + 1,
          std::memory_order_relaxed, std::memory_order_relaxed)) return value;
  }
  return 0;
}

bool checked_add(std::size_t& value, std::size_t addend) noexcept {
  if (addend > std::numeric_limits<std::size_t>::max() - value) return false;
  value += addend;
  return true;
}

bool checked_mul(std::size_t a, std::size_t b, std::size_t& out) noexcept {
  if (a != 0 && b > std::numeric_limits<std::size_t>::max() / a) return false;
  out = a * b;
  return true;
}

bool index_capacity(std::size_t capacity, std::size_t& out) noexcept {
  if (capacity == 0) { out = 0; return true; }
  if (capacity > std::numeric_limits<std::size_t>::max() / 2) return false;
  const auto minimum = capacity * 2;
  out = 1;
  while (out < minimum) {
    if (out > std::numeric_limits<std::size_t>::max() / 2) return false;
    out *= 2;
  }
  return true;
}

bool key_is_zero(const std::array<std::uint8_t, 32>& key) noexcept {
  return std::all_of(key.begin(), key.end(), [](std::uint8_t byte) { return byte == 0; });
}

bool valid_config(const ReceivingOwners::Config& config) noexcept {
  if (config.owner_capacity == 0 || config.owner_capacity >= UINT32_MAX ||
      config.revision_claim_capacity >= UINT32_MAX ||
      config.detached_claim_capacity >= UINT32_MAX) return false;
  if (std::all_of(config.boot_id.begin(), config.boot_id.end(),
                  [](std::uint8_t byte) { return byte == 0; })) return false;
  std::size_t owner_index{}, revision_index{}, detached_index{};
  if (!index_capacity(config.owner_capacity, owner_index) ||
      !index_capacity(config.revision_claim_capacity, revision_index) ||
      !index_capacity(config.detached_claim_capacity, detached_index) ||
      owner_index >= UINT32_MAX || revision_index >= UINT32_MAX ||
      detached_index >= UINT32_MAX) return false;
  return !key_is_zero(config.index_hash_key) || config.test_only_allow_zero_index_key;
}

void put_u16(std::uint16_t value, std::array<std::uint8_t, 2>& out) noexcept {
  out[0] = static_cast<std::uint8_t>(value);
  out[1] = static_cast<std::uint8_t>(value >> 8);
}
void put_u32(std::uint32_t value, std::array<std::uint8_t, 4>& out) noexcept {
  for (std::size_t i = 0; i < out.size(); ++i)
    out[i] = static_cast<std::uint8_t>(value >> (8 * i));
}
void put_u64(std::uint64_t value, std::array<std::uint8_t, 8>& out) noexcept {
  for (std::size_t i = 0; i < out.size(); ++i)
    out[i] = static_cast<std::uint8_t>(value >> (8 * i));
}
std::uint16_t get_u16(std::span<const std::uint8_t, 2> bytes) noexcept {
  return static_cast<std::uint16_t>(bytes[0]) |
      static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[1]) << 8);
}
std::uint32_t get_u32(std::span<const std::uint8_t, 4> bytes) noexcept {
  std::uint32_t value{};
  for (std::size_t i = 0; i < bytes.size(); ++i)
    value |= static_cast<std::uint32_t>(bytes[i]) << (8 * i);
  return value;
}
std::uint64_t get_u64(std::span<const std::uint8_t, 8> bytes) noexcept {
  std::uint64_t value{};
  for (std::size_t i = 0; i < bytes.size(); ++i)
    value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
  return value;
}

struct Writer {
  ReceivingOwners::CheckpointWrite callback{};
  void* context{};
  blake3_hasher hasher{};
  bool ok{true};
  Writer(ReceivingOwners::CheckpointWrite write, void* opaque)
      : callback(write), context(opaque) { blake3_hasher_init(&hasher); }
  bool bytes(std::span<const std::uint8_t> data) {
    if (!ok || callback == nullptr) return ok = false;
    try {
      if (!callback(context, data)) return ok = false;
    } catch (...) {
      return ok = false;
    }
    blake3_hasher_update(&hasher, data.data(), data.size());
    return true;
  }
  bool u8(std::uint8_t value) { return bytes({&value, 1}); }
  bool u16(std::uint16_t value) {
    std::array<std::uint8_t, 2> encoded{}; put_u16(value, encoded); return bytes(encoded);
  }
  bool u32(std::uint32_t value) {
    std::array<std::uint8_t, 4> encoded{}; put_u32(value, encoded); return bytes(encoded);
  }
  bool u64(std::uint64_t value) {
    std::array<std::uint8_t, 8> encoded{}; put_u64(value, encoded); return bytes(encoded);
  }
  bool finish() {
    if (!ok) return false;
    std::array<std::uint8_t, 32> digest{};
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    try { return callback(context, digest); } catch (...) { return false; }
  }
};

struct Reader {
  ReceivingOwners::CheckpointRead callback{};
  void* context{};
  blake3_hasher hasher{};
  bool ok{true};
  Reader(ReceivingOwners::CheckpointRead read, void* opaque)
      : callback(read), context(opaque) { blake3_hasher_init(&hasher); }
  bool bytes(std::span<std::uint8_t> data) {
    if (!ok || callback == nullptr) return ok = false;
    try {
      if (!callback(context, data)) return ok = false;
    } catch (...) {
      return ok = false;
    }
    blake3_hasher_update(&hasher, data.data(), data.size());
    return true;
  }
  bool u8(std::uint8_t& value) { return bytes({&value, 1}); }
  bool u16(std::uint16_t& value) {
    std::array<std::uint8_t, 2> encoded{};
    if (!bytes(encoded)) return false;
    value = get_u16(encoded); return true;
  }
  bool u32(std::uint32_t& value) {
    std::array<std::uint8_t, 4> encoded{};
    if (!bytes(encoded)) return false;
    value = get_u32(encoded); return true;
  }
  bool u64(std::uint64_t& value) {
    std::array<std::uint8_t, 8> encoded{};
    if (!bytes(encoded)) return false;
    value = get_u64(encoded); return true;
  }
  bool finish() {
    std::array<std::uint8_t, 32> actual{};
    if (callback == nullptr) return false;
    try {
      if (!callback(context, actual)) return false;
    } catch (...) {
      return false;
    }
    std::array<std::uint8_t, 32> expected{};
    blake3_hasher_finalize(&hasher, expected.data(), expected.size());
    return actual == expected;
  }
};

}  // namespace

struct ReceivingOwners::Impl {
  struct OwnerSlot {
    std::uint64_t generation{};
    OwnerId id{};
    std::uint32_t claim_slot{};
    std::uint64_t claim_generation{};
    OwnerKind kind{OwnerKind::kNone};
    bool claim_is_detached{};
    bool occupied{};
  };
  struct RevisionClaim {
    std::uint64_t generation{};
    std::uint32_t refs{};
    EvidenceArchive::ArchiveRef archive{};
    RetainedState::RevisionRef revision{};
    Digest payload_digest{};
    bool occupied{};
  };
  struct DetachedClaim {
    std::uint64_t generation{};
    std::uint32_t refs{};
    ClaimView claim{};
    bool occupied{};
  };
  enum class PendingKind : std::uint8_t { kNone, kAcquire, kRelease };
  struct Pending {
    std::uint64_t token{};
    std::uint32_t owner_slot{};
    std::uint32_t claim_slot{};
    OwnerKind kind{OwnerKind::kNone};
    OwnerId id{};
    ClaimView claim{};
    bool claim_is_detached{};
    bool owner_is_new{};
    bool claim_is_new{};
    PendingKind operation{PendingKind::kNone};
    bool active{};
  };

  RetainedState& retained;
  Config config;
  std::uint64_t instance{};
  Status init_status{Status::kOk};
  OwnerSlot* owners{};
  RevisionClaim* revision_claims{};
  DetachedClaim* detached_claims{};
  std::uint32_t* owner_index{};
  std::uint32_t* revision_claim_index{};
  std::uint32_t* detached_claim_index{};
  std::size_t owner_index_capacity{};
  std::size_t revision_index_capacity{};
  std::size_t detached_index_capacity{};
  std::size_t live_owner_count{};
  std::size_t live_revision_claim_count{};
  std::size_t live_detached_claim_count{};
  Pending pending{};
  std::uint64_t next_token{1};
  mutable std::size_t active_visits{};

  Impl(RetainedState& retained_state, const Config& supplied)
      : retained(retained_state), config(supplied), instance(next_instance()) {
    if (!valid_config(config) || instance == 0) {
      init_status = Status::kInvalid;
      return;
    }
    if (!index_capacity(config.owner_capacity, owner_index_capacity) ||
        !index_capacity(config.revision_claim_capacity, revision_index_capacity) ||
        !index_capacity(config.detached_claim_capacity, detached_index_capacity) ||
        owner_index_capacity >= UINT32_MAX || revision_index_capacity >= UINT32_MAX ||
        detached_index_capacity >= UINT32_MAX) {
      init_status = Status::kInvalid;
      return;
    }
    owners = new (std::nothrow) OwnerSlot[config.owner_capacity]{};
    if (config.revision_claim_capacity != 0)
      revision_claims = new (std::nothrow) RevisionClaim[config.revision_claim_capacity]{};
    if (config.detached_claim_capacity != 0)
      detached_claims = new (std::nothrow) DetachedClaim[config.detached_claim_capacity]{};
    owner_index = new (std::nothrow) std::uint32_t[owner_index_capacity]{};
    if (revision_index_capacity != 0)
      revision_claim_index = new (std::nothrow) std::uint32_t[revision_index_capacity]{};
    if (detached_index_capacity != 0)
      detached_claim_index = new (std::nothrow) std::uint32_t[detached_index_capacity]{};
    if (owners == nullptr || owner_index == nullptr ||
        (config.revision_claim_capacity != 0 &&
         (revision_claims == nullptr || revision_claim_index == nullptr)) ||
        (config.detached_claim_capacity != 0 &&
         (detached_claims == nullptr || detached_claim_index == nullptr))) {
      init_status = Status::kResourceLimit;
    }
  }

  ~Impl() {
    delete[] owners; delete[] revision_claims; delete[] detached_claims;
    delete[] owner_index; delete[] revision_claim_index; delete[] detached_claim_index;
  }

  static bool same_archive(const EvidenceArchive::ArchiveRef& a,
                           const EvidenceArchive::ArchiveRef& b) noexcept {
    return a.absolute_offset == b.absolute_offset && a.generation == b.generation &&
        a.length == b.length && a.digest == b.digest;
  }
  static bool same_archive_identity(const EvidenceArchive::ArchiveRef& a,
                                    const EvidenceArchive::ArchiveRef& b) noexcept {
    return a.absolute_offset == b.absolute_offset && a.generation == b.generation;
  }
  static bool same_revision(RetainedState::RevisionRef a,
                            RetainedState::RevisionRef b) noexcept {
    return a.slot == b.slot && a.generation == b.generation;
  }
  static bool same_frame(const ClaimView& a, const ClaimView& b) noexcept {
    return same_archive(a.archive, b.archive) &&
        a.signer_id == b.signer_id && a.producer_epoch == b.producer_epoch &&
        a.producer_sequence == b.producer_sequence && a.payload_digest == b.payload_digest;
  }
  static bool same_claim(const ClaimView& a, const ClaimView& b) noexcept {
    return same_frame(a, b) && a.revision.has_value() == b.revision.has_value() &&
        (!a.revision || same_revision(*a.revision, *b.revision));
  }

  std::uint64_t hash_owner(OwnerKind kind, const OwnerId& id) const noexcept {
    blake3_hasher hasher;
    std::array<std::uint8_t, BLAKE3_OUT_LEN> digest{};
    blake3_hasher_init_keyed(&hasher, config.index_hash_key.data());
    static constexpr char domain[] = "kargus.receiving.owner.v1";
    blake3_hasher_update(&hasher, domain, sizeof(domain));
    const auto encoded_kind = static_cast<std::uint8_t>(kind);
    blake3_hasher_update(&hasher, &encoded_kind, sizeof(encoded_kind));
    blake3_hasher_update(&hasher, id.data(), id.size());
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    return get_u64(std::span<const std::uint8_t, 8>(digest.data(), 8));
  }

  std::uint64_t hash_archive(const EvidenceArchive::ArchiveRef& archive,
                             std::uint8_t domain_tag) const noexcept {
    blake3_hasher hasher;
    std::array<std::uint8_t, BLAKE3_OUT_LEN> digest{};
    std::array<std::uint8_t, 16> encoded{};
    std::array<std::uint8_t, 8> offset_bytes{};
    std::array<std::uint8_t, 8> generation_bytes{};
    put_u64(archive.absolute_offset, offset_bytes);
    put_u64(archive.generation, generation_bytes);
    std::copy(offset_bytes.begin(), offset_bytes.end(), encoded.begin());
    std::copy(generation_bytes.begin(), generation_bytes.end(), encoded.begin() + 8);
    blake3_hasher_init_keyed(&hasher, config.index_hash_key.data());
    static constexpr char prefix[] = "kargus.receiving.claim.v1";
    blake3_hasher_update(&hasher, prefix, sizeof(prefix));
    blake3_hasher_update(&hasher, &domain_tag, sizeof(domain_tag));
    blake3_hasher_update(&hasher, encoded.data(), encoded.size());
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    return get_u64(std::span<const std::uint8_t, 8>(digest.data(), 8));
  }

  bool validate_claim(const ClaimInput& input, ClaimView& out) const {
    if (input.archive.length == 0 || input.archive.generation == 0 ||
        input.producer_epoch == 0 || input.producer_sequence == 0 ||
        std::all_of(input.signer_id.begin(), input.signer_id.end(),
                    [](std::uint8_t byte) { return byte == 0; })) return false;
    out.archive = input.archive;
    out.revision = input.revision;
    out.signer_id = input.signer_id;
    out.producer_epoch = input.producer_epoch;
    out.producer_sequence = input.producer_sequence;
    out.payload_digest = input.payload_digest;
    out.payload_digest_available = true;
    if (input.revision) {
      if (input.revision->reserved != 0) return false;
      RetainedState::RevisionView revision{};
      if (retained.resolve(*input.revision, revision) != RetainedState::Status::kOk)
        return false;
      const auto& ref = revision.evidence;
      if (ref.append_log_offset != input.archive.absolute_offset ||
          ref.archive_generation != input.archive.generation || ref.length != input.archive.length ||
          ref.digest != input.archive.digest || revision.signer_id != input.signer_id ||
          ref.producer_epoch != input.producer_epoch || ref.sequence != input.producer_sequence)
        return false;
    }
    return true;
  }

  bool fill_claim(bool detached, std::uint32_t slot, std::uint64_t generation,
                  ClaimView& out) const {
    if (detached) {
      if (!detached_claims[slot].occupied || detached_claims[slot].generation != generation) {
        out = {};
        return false;
      }
      out = detached_claims[slot].claim;
      return true;
    }
    const auto& claim = revision_claims[slot];
    if (!claim.occupied || claim.generation != generation) { out = {}; return false; }
    RetainedState::RevisionView revision{};
    const auto status = retained.resolve(claim.revision, revision);
    if (status != RetainedState::Status::kOk) { out = {}; return false; }
    out.archive.absolute_offset = revision.evidence.append_log_offset;
    out.archive.generation = revision.evidence.archive_generation;
    out.archive.length = revision.evidence.length;
    out.archive.digest = revision.evidence.digest;
    out.revision = claim.revision;
    out.signer_id = revision.signer_id;
    out.producer_epoch = revision.evidence.producer_epoch;
    out.producer_sequence = revision.evidence.sequence;
    out.payload_digest = claim.payload_digest;
    out.payload_digest_available = true;
    return true;
  }

  std::uint32_t find_owner(OwnerKind kind, const OwnerId& id) const noexcept {
    if (owner_index_capacity == 0) return kEmpty;
    const auto mask = owner_index_capacity - 1;
    auto bucket = static_cast<std::size_t>(hash_owner(kind, id)) & mask;
    for (std::size_t probe = 0; probe < std::min(owner_index_capacity, kMaxProbes); ++probe) {
      const auto item = owner_index[bucket];
      if (item == kEmpty) return kEmpty;
      if (item != kTombstone) {
        const auto slot = item - 1;
        if (owners[slot].occupied && owners[slot].kind == kind && owners[slot].id == id)
          return item;
      }
      bucket = (bucket + 1) & mask;
    }
    return kTombstone;
  }

  std::uint32_t find_claim(bool detached, const EvidenceArchive::ArchiveRef& archive) const noexcept {
    const auto capacity = detached ? detached_index_capacity : revision_index_capacity;
    const auto* index = detached ? detached_claim_index : revision_claim_index;
    if (capacity == 0) return kEmpty;
    const auto mask = capacity - 1;
    auto bucket = static_cast<std::size_t>(hash_archive(archive, detached ? 2 : 1)) & mask;
    for (std::size_t probe = 0; probe < std::min(capacity, kMaxProbes); ++probe) {
      const auto item = index[bucket];
      if (item == kEmpty) return kEmpty;
      if (item != kTombstone) {
        const auto slot = item - 1;
        const auto& candidate_archive = detached ? detached_claims[slot].claim.archive
                                                 : revision_claims[slot].archive;
        if ((detached ? detached_claims[slot].occupied : revision_claims[slot].occupied) &&
            same_archive_identity(candidate_archive, archive)) return item;
      }
      bucket = (bucket + 1) & mask;
    }
    return kTombstone;
  }

  std::uint32_t insertion_bucket(bool owner, bool detached,
      OwnerKind kind, const OwnerId& id, const EvidenceArchive::ArchiveRef& archive) const noexcept {
    const auto capacity = owner ? owner_index_capacity :
        (detached ? detached_index_capacity : revision_index_capacity);
    const auto* index = owner ? owner_index : (detached ? detached_claim_index : revision_claim_index);
    if (capacity == 0) return kTombstone;
    const auto hash = owner ? hash_owner(kind, id) : hash_archive(archive, detached ? 2 : 1);
    const auto mask = capacity - 1;
    auto bucket = static_cast<std::size_t>(hash) & mask;
    std::uint32_t tombstone = kTombstone;
    for (std::size_t probe = 0; probe < std::min(capacity, kMaxProbes); ++probe) {
      if (index[bucket] == kTombstone && tombstone == kTombstone)
        tombstone = static_cast<std::uint32_t>(bucket);
      if (index[bucket] == kEmpty)
        return tombstone == kTombstone ? static_cast<std::uint32_t>(bucket) : tombstone;
      bucket = (bucket + 1) & mask;
    }
    return tombstone;
  }

  std::uint32_t free_owner_slot() const noexcept {
    for (std::size_t i = 0; i < config.owner_capacity; ++i)
      if (!owners[i].occupied) return static_cast<std::uint32_t>(i);
    return kTombstone;
  }
  std::uint32_t free_claim_slot(bool detached) const noexcept {
    const auto capacity = detached ? config.detached_claim_capacity : config.revision_claim_capacity;
    if (detached) {
      for (std::size_t i = 0; i < capacity; ++i)
        if (!detached_claims[i].occupied) return static_cast<std::uint32_t>(i);
    } else {
      for (std::size_t i = 0; i < capacity; ++i)
        if (!revision_claims[i].occupied) return static_cast<std::uint32_t>(i);
    }
    return kTombstone;
  }

  bool clear() const noexcept {
    if (pending.active || active_visits != 0 || live_owner_count != 0 || live_revision_claim_count != 0 ||
        live_detached_claim_count != 0) return false;
    for (std::size_t i = 0; i < config.owner_capacity; ++i)
      if (owners[i].occupied || owners[i].generation != 0) return false;
    for (std::size_t i = 0; i < config.revision_claim_capacity; ++i)
      if (revision_claims[i].occupied || revision_claims[i].generation != 0) return false;
    for (std::size_t i = 0; i < config.detached_claim_capacity; ++i)
      if (detached_claims[i].occupied || detached_claims[i].generation != 0) return false;
    return true;
  }

  void reset() noexcept {
    std::fill_n(owners, config.owner_capacity, OwnerSlot{});
    if (revision_claims) std::fill_n(revision_claims, config.revision_claim_capacity, RevisionClaim{});
    if (detached_claims) std::fill_n(detached_claims, config.detached_claim_capacity, DetachedClaim{});
    std::fill_n(owner_index, owner_index_capacity, kEmpty);
    if (revision_claim_index) std::fill_n(revision_claim_index, revision_index_capacity, kEmpty);
    if (detached_claim_index) std::fill_n(detached_claim_index, detached_index_capacity, kEmpty);
    live_owner_count = live_revision_claim_count = live_detached_claim_count = 0;
    pending = {};
  }
};

std::optional<std::size_t> ReceivingOwners::required_allocation_bytes(
    const Config& config) noexcept {
  if (!valid_config(config)) return std::nullopt;
  std::size_t owner_index_count{}, revision_index_count{}, detached_index_count{};
  if (!index_capacity(config.owner_capacity, owner_index_count) ||
      !index_capacity(config.revision_claim_capacity, revision_index_count) ||
      !index_capacity(config.detached_claim_capacity, detached_index_count)) return std::nullopt;
  std::size_t total = sizeof(Impl);
  std::size_t bytes{};
  if (!checked_mul(config.owner_capacity, sizeof(Impl::OwnerSlot), bytes) || !checked_add(total, bytes) ||
      !checked_mul(config.revision_claim_capacity, sizeof(Impl::RevisionClaim), bytes) || !checked_add(total, bytes) ||
      !checked_mul(config.detached_claim_capacity, sizeof(Impl::DetachedClaim), bytes) || !checked_add(total, bytes) ||
      !checked_mul(owner_index_count, sizeof(std::uint32_t), bytes) || !checked_add(total, bytes) ||
      !checked_mul(revision_index_count, sizeof(std::uint32_t), bytes) || !checked_add(total, bytes) ||
      !checked_mul(detached_index_count, sizeof(std::uint32_t), bytes) || !checked_add(total, bytes))
    return std::nullopt;
  return total;
}

ReceivingOwners::ReceivingOwners(RetainedState& retained, const Config& config)
    : impl_(std::make_unique<Impl>(retained, config)) {
  if (impl_->init_status != Status::kOk) throw std::invalid_argument("invalid receiving-owner profile");
}
ReceivingOwners::~ReceivingOwners() = default;
std::size_t ReceivingOwners::allocated_bytes() const noexcept {
  return required_allocation_bytes(impl_->config).value_or(0);
}
ReceivingOwners::Status ReceivingOwners::status() const noexcept { return impl_->init_status; }

ReceivingOwners::Status ReceivingOwners::prepare_acquire(OwnerKind kind, const OwnerId& id,
    const ClaimInput& input, Reservation& out) {
  out = {};
  auto& state = *impl_;
  if (state.init_status != Status::kOk) return state.init_status;
  if (state.pending.active || state.active_visits != 0) return Status::kResourceLimit;
  if (kind == OwnerKind::kNone || kind == OwnerKind::kRetainedRevision ||
      std::all_of(id.begin(), id.end(), [](std::uint8_t byte) { return byte == 0; }))
    return Status::kInvalid;
  ClaimView claim{};
  if (!state.validate_claim(input, claim)) return input.revision ? Status::kStaleReference : Status::kInvalid;

  const auto owner_item = state.find_owner(kind, id);
  if (owner_item == kTombstone) return Status::kResourceLimit;
  if (owner_item != kEmpty) {
    const auto& owner = state.owners[owner_item - 1];
    ClaimView existing{};
    if (!state.fill_claim(owner.claim_is_detached, owner.claim_slot,
                          owner.claim_generation, existing)) return Status::kIncomplete;
    return Impl::same_claim(existing, claim) ? Status::kDuplicate : Status::kConflict;
  }

  const bool detached = !input.revision.has_value();
  auto claim_item = state.find_claim(detached, input.archive);
  // Detect an archive-offset/generation reused with changed metadata in either pool.
  const auto other_item = state.find_claim(!detached, input.archive);
  if (claim_item == kTombstone || other_item == kTombstone) return Status::kResourceLimit;
  if (other_item != kEmpty) {
    ClaimView existing{};
    const auto slot = other_item - 1;
    if (!state.fill_claim(!detached, slot,
          detached ? state.revision_claims[slot].generation
                   : state.detached_claims[slot].generation, existing)) return Status::kIncomplete;
    // Distinct owners may keep a detached assessment claim and a revision-bound
    // proof claim for the same exact frame. Neither claim is retargeted.
    if (!Impl::same_frame(existing, claim)) return Status::kConflict;
  }
  std::uint32_t claim_slot{};
  const bool claim_new = claim_item == kEmpty;
  if (claim_new) {
    claim_slot = state.free_claim_slot(detached);
    if (claim_slot == kTombstone) return Status::kResourceLimit;
    const auto generation = detached ? state.detached_claims[claim_slot].generation
                                     : state.revision_claims[claim_slot].generation;
    if (generation == UINT64_MAX) return Status::kResourceLimit;
    if (state.insertion_bucket(false, detached, kind, id, input.archive) == kTombstone)
      return Status::kResourceLimit;
  } else {
    claim_slot = claim_item - 1;
    ClaimView existing{};
    if (!state.fill_claim(detached, claim_slot,
          detached ? state.detached_claims[claim_slot].generation
                   : state.revision_claims[claim_slot].generation, existing)) return Status::kIncomplete;
    if (!Impl::same_claim(existing, claim)) return Status::kConflict;
    const auto refs = detached ? state.detached_claims[claim_slot].refs
                               : state.revision_claims[claim_slot].refs;
    if (refs == UINT32_MAX) return Status::kResourceLimit;
  }
  const auto owner_slot = state.free_owner_slot();
  if (owner_slot == kTombstone ||
      state.insertion_bucket(true, false, kind, id, input.archive) == kTombstone)
    return Status::kResourceLimit;
  if (state.owners[owner_slot].generation == UINT64_MAX) return Status::kResourceLimit;
  if (state.next_token == 0 || state.next_token == UINT64_MAX) return Status::kResourceLimit;
  state.pending = {state.next_token++, owner_slot, claim_slot, kind, id, claim, detached,
                   true, claim_new, Impl::PendingKind::kAcquire, true};
  out = {state.pending.token, state.instance};
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::commit_acquire(Reservation reservation,
                                                         OwnerHandle& out) {
  auto& state = *impl_;
  if (state.active_visits != 0) return Status::kResourceLimit;
  if (!state.pending.active || state.pending.operation != Impl::PendingKind::kAcquire ||
      reservation.instance != state.instance || reservation.token != state.pending.token)
    return Status::kInvalidReservation;
  auto& owner = state.owners[state.pending.owner_slot];
  const auto owner_bucket = state.insertion_bucket(true, false, state.pending.kind,
      state.pending.id, state.pending.claim.archive);
  const auto claim_bucket = state.pending.claim_is_new ?
      state.insertion_bucket(false, state.pending.claim_is_detached, state.pending.kind,
          state.pending.id, state.pending.claim.archive) : 0;
  const auto claim_generation = state.pending.claim_is_detached
      ? state.detached_claims[state.pending.claim_slot].generation
      : state.revision_claims[state.pending.claim_slot].generation;
  if (owner_bucket == kTombstone ||
      (state.pending.claim_is_new && claim_bucket == kTombstone) ||
      owner.generation == UINT64_MAX ||
      (state.pending.claim_is_new && claim_generation == UINT64_MAX))
    return Status::kResourceLimit;
  if (state.pending.claim.revision) {
    RetainedState::RevisionView current{};
    if (state.retained.resolve(*state.pending.claim.revision, current) != RetainedState::Status::kOk ||
        current.evidence.append_log_offset != state.pending.claim.archive.absolute_offset ||
        current.evidence.archive_generation != state.pending.claim.archive.generation ||
        current.evidence.length != state.pending.claim.archive.length ||
        current.evidence.digest != state.pending.claim.archive.digest ||
        current.signer_id != state.pending.claim.signer_id ||
        current.evidence.producer_epoch != state.pending.claim.producer_epoch ||
        current.evidence.sequence != state.pending.claim.producer_sequence)
      return Status::kStaleReference;
  }
  ++owner.generation;
  owner.id = state.pending.id;
  owner.claim_slot = state.pending.claim_slot;
  owner.claim_generation = claim_generation + (state.pending.claim_is_new ? 1U : 0U);
  owner.kind = state.pending.kind;
  owner.claim_is_detached = state.pending.claim_is_detached;
  owner.occupied = true;
  state.owner_index[owner_bucket] = state.pending.owner_slot + 1;

  if (state.pending.claim_is_detached) {
    auto& claim = state.detached_claims[state.pending.claim_slot];
    if (state.pending.claim_is_new) {
      ++claim.generation;
      claim.claim = state.pending.claim;
      claim.refs = 0;
      claim.occupied = true;
      state.detached_claim_index[claim_bucket] = state.pending.claim_slot + 1;
      ++state.live_detached_claim_count;
    }
    ++claim.refs;
  } else {
    auto& claim = state.revision_claims[state.pending.claim_slot];
    if (state.pending.claim_is_new) {
      ++claim.generation;
      claim.archive = state.pending.claim.archive;
      claim.revision = *state.pending.claim.revision;
      claim.payload_digest = state.pending.claim.payload_digest;
      claim.refs = 0;
      claim.occupied = true;
      state.revision_claim_index[claim_bucket] = state.pending.claim_slot + 1;
      ++state.live_revision_claim_count;
    }
    ++claim.refs;
  }
  ++state.live_owner_count;
  out = {state.pending.owner_slot, 0, owner.generation, state.instance};
  state.pending = {};
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::prepare_release(OwnerHandle handle,
    ReleaseGuard guard, void* context, Reservation& out) {
  out = {};
  auto& state = *impl_;
  if (state.init_status != Status::kOk) return state.init_status;
  if (state.pending.active || state.active_visits != 0) return Status::kResourceLimit;
  if (handle.reserved != 0 || handle.instance != state.instance ||
      handle.slot >= state.config.owner_capacity)
    return Status::kStaleReference;
  auto& owner = state.owners[handle.slot];
  if (!owner.occupied || owner.generation != handle.generation) return Status::kStaleReference;
  if (guard == nullptr) return Status::kPinned;
  if (state.next_token == 0 || state.next_token == UINT64_MAX) return Status::kResourceLimit;
  state.pending = {state.next_token++, handle.slot, owner.claim_slot, owner.kind, owner.id,
                   {}, owner.claim_is_detached, false, false,
                   Impl::PendingKind::kRelease, true};
  OwnerView view{};
  const auto resolved = resolve(handle, view);
  if (resolved != Status::kOk) { state.pending = {}; return Status::kIncomplete; }
  bool allowed = false;
  try { allowed = guard(context, view); } catch (...) { allowed = false; }
  if (!allowed) { state.pending = {}; return Status::kPinned; }
  out = {state.pending.token, state.instance};
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::commit_release(Reservation reservation) {
  auto& state = *impl_;
  if (state.active_visits != 0) return Status::kResourceLimit;
  if (!state.pending.active || state.pending.operation != Impl::PendingKind::kRelease ||
      reservation.instance != state.instance || reservation.token != state.pending.token)
    return Status::kInvalidReservation;
  const auto owner_slot = state.pending.owner_slot;
  auto& owner = state.owners[owner_slot];
  const bool detached = owner.claim_is_detached;
  const auto claim_slot = owner.claim_slot;
  const auto claim_generation = owner.claim_generation;
  const auto actual_claim_generation = detached ? state.detached_claims[claim_slot].generation
                                                : state.revision_claims[claim_slot].generation;
  std::size_t owner_bucket = state.owner_index_capacity;
  for (std::size_t i = 0; i < state.owner_index_capacity; ++i)
    if (state.owner_index[i] == owner_slot + 1) { owner_bucket = i; break; }
  const auto claim_refs = detached ? state.detached_claims[claim_slot].refs
                                  : state.revision_claims[claim_slot].refs;
  if (claim_generation != actual_claim_generation || claim_refs == 0 ||
      owner_bucket == state.owner_index_capacity) return Status::kIncomplete;
  state.owner_index[owner_bucket] = kTombstone;
  owner.occupied = false;
  owner.id = {};
  owner.kind = OwnerKind::kNone;
  owner.claim_slot = 0;
  owner.claim_generation = 0;
  owner.claim_is_detached = false;
  --state.live_owner_count;
  if (detached) {
    auto& claim = state.detached_claims[claim_slot];
    if (--claim.refs == 0) {
      for (std::size_t i = 0; i < state.detached_index_capacity; ++i)
        if (state.detached_claim_index[i] == claim_slot + 1) {
          state.detached_claim_index[i] = kTombstone; break;
        }
      claim.occupied = false;
      claim.claim = {};
      --state.live_detached_claim_count;
    }
  } else {
    auto& claim = state.revision_claims[claim_slot];
    if (--claim.refs == 0) {
      for (std::size_t i = 0; i < state.revision_index_capacity; ++i)
        if (state.revision_claim_index[i] == claim_slot + 1) {
          state.revision_claim_index[i] = kTombstone; break;
        }
      claim.occupied = false;
      claim.archive = {};
      claim.revision = {};
      claim.payload_digest = {};
      --state.live_revision_claim_count;
    }
  }
  state.pending = {};
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::cancel(Reservation reservation) {
  auto& state = *impl_;
  if (state.active_visits != 0) return Status::kResourceLimit;
  if (!state.pending.active || reservation.instance != state.instance ||
      reservation.token != state.pending.token) return Status::kInvalidReservation;
  state.pending = {};
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::resolve(OwnerHandle handle, OwnerView& out) const {
  const auto& state = *impl_;
  if (handle.reserved != 0 || handle.instance != state.instance ||
      handle.slot >= state.config.owner_capacity)
    return Status::kStaleReference;
  const auto& owner = state.owners[handle.slot];
  if (!owner.occupied || owner.generation != handle.generation) return Status::kStaleReference;
  out = {};
  out.kind = owner.kind;
  out.id = owner.id;
  out.handle = handle;
  if (!state.fill_claim(owner.claim_is_detached, owner.claim_slot,
                        owner.claim_generation, out.claim) ||
      !out.claim.payload_digest_available) return Status::kIncomplete;
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::find_named(
    OwnerKind kind, const OwnerId& id, OwnerView& out) const {
  out = {};
  const auto& state = *impl_;
  if (state.init_status != Status::kOk) return state.init_status;
  if (state.pending.active || state.active_visits != 0) return Status::kIncomplete;
  if (kind < OwnerKind::kAssessmentWork || kind > OwnerKind::kProposalProof ||
      std::all_of(id.begin(), id.end(), [](std::uint8_t byte) { return byte == 0; }))
    return Status::kInvalid;
  const auto item = state.find_owner(kind, id);
  if (item == kTombstone) return Status::kResourceLimit;
  if (item == kEmpty) return Status::kNotFound;
  const auto slot = item - 1;
  OwnerView candidate{};
  const auto result = resolve({slot, 0, state.owners[slot].generation, state.instance}, candidate);
  if (result != Status::kOk) return result;
  out = candidate;
  return Status::kOk;
}

ReceivingOwners::OwnerId ReceivingOwners::canonical_retained_owner_id(
    const std::array<std::uint8_t, RetainedState::kBootIdBytes>& boot_id,
    RetainedState::RevisionRef revision) noexcept {
  OwnerId id{};
  id[0] = 'R'; id[1] = '1';
  std::copy(boot_id.begin(), boot_id.end(), id.begin() + 4);
  std::array<std::uint8_t, 4> slot{};
  std::array<std::uint8_t, 8> generation{};
  put_u32(revision.slot, slot); put_u64(revision.generation, generation);
  std::copy(slot.begin(), slot.end(), id.begin() + 20);
  std::copy(generation.begin(), generation.end(), id.begin() + 24);
  return id;
}

ReceivingOwners::Status ReceivingOwners::visit_named(OwnerVisitor visitor, void* context) const {
  auto& state = *impl_;
  if (visitor == nullptr || state.pending.active || state.active_visits != 0)
    return Status::kIncomplete;
  ++state.active_visits;
  for (std::size_t i = 0; i < state.config.owner_capacity; ++i) {
    const auto& owner = state.owners[i];
    if (!owner.occupied) continue;
    OwnerView view{};
    view.kind = owner.kind;
    view.id = owner.id;
    view.handle = {static_cast<std::uint32_t>(i), 0, owner.generation, state.instance};
    if (!state.fill_claim(owner.claim_is_detached, owner.claim_slot,
                          owner.claim_generation, view.claim) ||
        !view.claim.payload_digest_available || !visitor(context, view)) {
      --state.active_visits;
      return Status::kIncomplete;
    }
  }
  --state.active_visits;
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::visit_archive_owners(OwnerVisitor visitor,
                                                               void* context) const {
  auto& state = *impl_;
  if (visitor == nullptr || state.pending.active || state.active_visits != 0)
    return Status::kIncomplete;
  ++state.active_visits;
  struct Context { const Impl* state; OwnerVisitor visitor; void* context; bool ok{true}; };
  Context inner{&state, visitor, context};
  const auto retained_status = state.retained.visit_owned_revisions(
      [](void* opaque, const RetainedState::OwnedRevisionView& revision) noexcept {
        auto& ctx = *static_cast<Context*>(opaque);
        if (revision.revision.anchor.host_boot_id != ctx.state->config.boot_id) {
          ctx.ok = false;
          return false;
        }
        if (!revision.archive_reference_owned) return true;
        OwnerView view{};
        view.kind = OwnerKind::kRetainedRevision;
        view.id = ReceivingOwners::canonical_retained_owner_id(
            ctx.state->config.boot_id, revision.ref);
        view.implicit_canonical = true;
        view.claim.archive.absolute_offset = revision.revision.evidence.append_log_offset;
        view.claim.archive.generation = revision.revision.evidence.archive_generation;
        view.claim.archive.length = revision.revision.evidence.length;
        view.claim.archive.digest = revision.revision.evidence.digest;
        view.claim.revision = revision.ref;
        view.claim.signer_id = revision.revision.signer_id;
        view.claim.producer_epoch = revision.revision.evidence.producer_epoch;
        view.claim.producer_sequence = revision.revision.evidence.sequence;
        view.claim.payload_digest_available = false;
        if (!ctx.visitor(ctx.context, view)) { ctx.ok = false; return false; }
        return true;
      }, &inner);
  if (retained_status != RetainedState::Status::kOk || !inner.ok) {
    --state.active_visits;
    return Status::kIncomplete;
  }
  for (std::size_t i = 0; i < state.config.owner_capacity; ++i) {
    const auto& owner = state.owners[i];
    if (!owner.occupied) continue;
    OwnerView view{};
    view.kind = owner.kind;
    view.id = owner.id;
    view.handle = {static_cast<std::uint32_t>(i), 0, owner.generation, state.instance};
    if (!state.fill_claim(owner.claim_is_detached, owner.claim_slot,
                          owner.claim_generation, view.claim) ||
        !view.claim.payload_digest_available || !visitor(context, view)) {
      --state.active_visits;
      return Status::kIncomplete;
    }
  }
  --state.active_visits;
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::expected_pin_count(
    const EvidenceArchive::ArchiveRef& reference, std::uint32_t& out) const {
  auto& state = *impl_;
  if (state.pending.active || state.active_visits != 0) return Status::kIncomplete;
  ++state.active_visits;
  struct CountContext { const EvidenceArchive::ArchiveRef* reference; std::uint32_t count{}; } count{&reference};
  const auto retained_status = state.retained.visit_owned_revisions(
      [](void* opaque, const RetainedState::OwnedRevisionView& revision) noexcept {
        auto& ctx = *static_cast<CountContext*>(opaque);
        if (!revision.archive_reference_owned) return true;
        const auto& evidence = revision.revision.evidence;
        if (evidence.append_log_offset == ctx.reference->absolute_offset &&
            evidence.archive_generation == ctx.reference->generation) {
          if (evidence.length != ctx.reference->length || evidence.digest != ctx.reference->digest ||
              ctx.count == UINT32_MAX) return false;
          ++ctx.count;
        }
        return true;
      }, &count);
  if (retained_status != RetainedState::Status::kOk) {
    --state.active_visits;
    return Status::kIncomplete;
  }
  for (std::size_t i = 0; i < state.config.owner_capacity; ++i) {
    const auto& owner = state.owners[i];
    if (!owner.occupied) continue;
    ClaimView claim{};
    if (!state.fill_claim(owner.claim_is_detached, owner.claim_slot,
                          owner.claim_generation, claim) ||
        !claim.payload_digest_available) { --state.active_visits; return Status::kIncomplete; }
    if (Impl::same_archive_identity(claim.archive, reference) &&
        !Impl::same_archive(claim.archive, reference)) {
      --state.active_visits;
      return Status::kIncomplete;
    }
    if (Impl::same_archive(claim.archive, reference)) {
      if (count.count == UINT32_MAX) { --state.active_visits; return Status::kResourceLimit; }
      ++count.count;
    }
  }
  out = count.count;
  --state.active_visits;
  return Status::kOk;
}

ReceivingOwners::Status ReceivingOwners::reconcile_archive(
    const EvidenceArchive& archive, std::size_t scratch_byte_limit,
    std::size_t& scratch_bytes, ArchivePinView pin_view, void* pin_view_context) const {
  scratch_bytes = 0;
  const auto& state = *impl_;
  if (state.pending.active || state.active_visits != 0 ||
      archive.status() != EvidenceArchive::Status::kOk ||
      archive.recovery_status() != EvidenceArchive::Status::kOk)
    return Status::kIncomplete;
  struct Identity {
    std::uint64_t offset{}, generation{};
    bool operator<(const Identity& other) const noexcept {
      return offset < other.offset || (offset == other.offset && generation < other.generation);
    }
  };
  auto capacity = state.retained.live_revisions();
  if (!checked_add(capacity, state.live_owner_count)) return Status::kResourceLimit;
  std::size_t required{};
  if (!checked_mul(capacity, sizeof(Identity), required) || required > scratch_byte_limit)
    return Status::kResourceLimit;
  std::unique_ptr<Identity[]> identities;
  if (capacity != 0) {
    identities.reset(new (std::nothrow) Identity[capacity]);
    if (!identities) return Status::kResourceLimit;
  }
  scratch_bytes = required;
  struct Context {
    const EvidenceArchive* archive;
    Identity* identities;
    std::size_t capacity{}, used{}, matched{};
    ArchivePinView pin_view{};
    void* pin_view_context{};
  } context{&archive, identities.get(), capacity, 0, 0, pin_view, pin_view_context};
  const auto collected = visit_archive_owners(
      [](void* raw, const OwnerView& owner) noexcept {
        auto& ctx = *static_cast<Context*>(raw);
        if (ctx.used == ctx.capacity) return false;
        EvidenceArchive::RecordView record{};
        if (ctx.archive->inspect(owner.claim.archive, record) != EvidenceArchive::Status::kOk)
          return false;
        ctx.identities[ctx.used++] = {owner.claim.archive.absolute_offset,
                                     owner.claim.archive.generation};
        return true;
      }, &context);
  if (collected != Status::kOk) return Status::kIncomplete;
  if (context.used > 1) std::sort(identities.get(), identities.get() + context.used);
  const auto scanned = archive.visit_committed(
      [](void* raw, const EvidenceArchive::RecordView& record) {
        auto& ctx = *static_cast<Context*>(raw);
        std::uint32_t pins = record.pins;
        if (ctx.pin_view && !ctx.pin_view(ctx.pin_view_context, record, pins)) return false;
        if (ctx.used == 0) return pins == 0;
        const Identity identity{record.reference.absolute_offset, record.reference.generation};
        const auto matches = std::equal_range(ctx.identities, ctx.identities + ctx.used, identity);
        const auto expected = static_cast<std::size_t>(matches.second - matches.first);
        if (expected != pins || expected > ctx.used - ctx.matched) return false;
        ctx.matched += expected;
        return true;
      }, &context);
  return scanned == EvidenceArchive::Status::kOk && context.matched == context.used
      ? Status::kOk : Status::kIncomplete;
}

std::size_t ReceivingOwners::live_owners() const noexcept { return impl_->live_owner_count; }
std::size_t ReceivingOwners::live_claims() const noexcept {
  return impl_->live_revision_claim_count + impl_->live_detached_claim_count;
}

std::size_t ReceivingOwners::checkpoint_bytes() const noexcept {
  const auto& c = impl_->config;
  constexpr std::size_t header = 8 + 4 + 16 + 8 * 3 + 8 * 3;
  constexpr std::size_t owner_bytes = 1 + 1 + 2 + 8 + 4 + 8 + 32;
  constexpr std::size_t revision_claim_bytes = 1 + 1 + 2 + 8 + 4 + 4 + 52 + 4 + 4 + 8 + 32;
  constexpr std::size_t detached_claim_bytes = 1 + 1 + 2 + 8 + 4 + 4 + 52 + 32 + 8 + 8 + 32;
  std::size_t total = header, bytes{};
  if (!checked_mul(c.owner_capacity, owner_bytes, bytes) || !checked_add(total, bytes) ||
      !checked_mul(c.revision_claim_capacity, revision_claim_bytes, bytes) ||
      !checked_add(total, bytes) ||
      !checked_mul(c.detached_claim_capacity, detached_claim_bytes, bytes) ||
      !checked_add(total, bytes) || !checked_add(total, 32)) return 0;
  return total;
}

ReceivingOwners::Status ReceivingOwners::write_checkpoint(CheckpointWrite write,
                                                            void* context) const {
  auto& state = *impl_;
  if (write == nullptr || state.pending.active || state.active_visits != 0)
    return Status::kIncomplete;
  ++state.active_visits;
  Writer writer(write, context);
  writer.bytes(kCheckpointMagic); writer.u32(kCheckpointVersion);
  writer.bytes(state.config.boot_id);
  writer.u64(state.config.owner_capacity); writer.u64(state.config.revision_claim_capacity);
  writer.u64(state.config.detached_claim_capacity);
  writer.u64(state.live_owner_count); writer.u64(state.live_revision_claim_count);
  writer.u64(state.live_detached_claim_count);
  for (std::size_t i = 0; i < state.config.owner_capacity; ++i) {
    const auto& item = state.owners[i];
    writer.u8(item.occupied ? 1 : 0); writer.u8(static_cast<std::uint8_t>(item.kind));
    writer.u16(item.claim_is_detached ? 1 : 0); writer.u64(item.generation);
    writer.u32(item.claim_slot); writer.u64(item.claim_generation); writer.bytes(item.id);
  }
  auto write_archive = [&](const EvidenceArchive::ArchiveRef& ref) {
    writer.u64(ref.absolute_offset); writer.u64(ref.generation); writer.u32(ref.length);
    writer.bytes(ref.digest);
  };
  for (std::size_t i = 0; i < state.config.revision_claim_capacity; ++i) {
    const auto& item = state.revision_claims[i];
    writer.u8(item.occupied ? 1 : 0); writer.u8(0); writer.u16(0);
    writer.u64(item.generation); writer.u32(item.refs); writer.u32(0); write_archive(item.archive);
    writer.u32(item.revision.slot); writer.u32(0); writer.u64(item.revision.generation);
    writer.bytes(item.payload_digest);
  }
  for (std::size_t i = 0; i < state.config.detached_claim_capacity; ++i) {
    const auto& item = state.detached_claims[i];
    writer.u8(item.occupied ? 1 : 0); writer.u8(0); writer.u16(0);
    writer.u64(item.generation); writer.u32(item.refs); writer.u32(0);
    write_archive(item.claim.archive); writer.bytes(item.claim.signer_id);
    writer.u64(item.claim.producer_epoch); writer.u64(item.claim.producer_sequence);
    writer.bytes(item.claim.payload_digest);
  }
  const bool written = writer.finish();
  --state.active_visits;
  return written ? Status::kOk : Status::kIncomplete;
}

ReceivingOwners::Status ReceivingOwners::restore_checkpoint(CheckpointRead read,
                                                             void* context) {
  auto& state = *impl_;
  if (read == nullptr || !state.clear()) return Status::kIncomplete;
  ++state.active_visits;
  auto fail = [&](Status failure = Status::kIncomplete) {
    --state.active_visits;
    state.reset();
    return failure;
  };
  Reader reader(read, context);
  std::array<std::uint8_t, 8> magic{};
  std::uint32_t version{};
  std::array<std::uint8_t, 16> boot{};
  std::array<std::uint64_t, 6> counts{};
  if (!reader.bytes(magic) || !reader.u32(version) || !reader.bytes(boot)) return fail();
  for (auto& count : counts) if (!reader.u64(count)) return fail();
  if (magic != kCheckpointMagic || version != kCheckpointVersion) return fail();
  if (boot != state.config.boot_id) return fail(Status::kWrongBoot);
  if (counts[0] != state.config.owner_capacity ||
      counts[1] != state.config.revision_claim_capacity ||
      counts[2] != state.config.detached_claim_capacity) return fail(Status::kResourceLimit);
  const auto expected_live_owners = counts[3];
  const auto expected_live_revision_claims = counts[4];
  const auto expected_live_detached_claims = counts[5];
  for (std::size_t i = 0; i < state.config.owner_capacity; ++i) {
    auto& item = state.owners[i];
    std::uint8_t occupied{}, kind{};
    std::uint16_t flags{};
    if (!reader.u8(occupied) || !reader.u8(kind) || !reader.u16(flags) ||
        !reader.u64(item.generation) || !reader.u32(item.claim_slot) ||
        !reader.u64(item.claim_generation) || !reader.bytes(item.id)) return fail();
    if (occupied > 1 || flags > 1 ||
        kind > static_cast<std::uint8_t>(OwnerKind::kProposalProof)) return fail();
    item.occupied = occupied != 0; item.kind = static_cast<OwnerKind>(kind);
    item.claim_is_detached = flags != 0;
  }
  auto read_archive = [&](EvidenceArchive::ArchiveRef& ref) {
    return reader.u64(ref.absolute_offset) && reader.u64(ref.generation) &&
        reader.u32(ref.length) && reader.bytes(ref.digest);
  };
  for (std::size_t i = 0; i < state.config.revision_claim_capacity; ++i) {
    auto& item = state.revision_claims[i];
    std::uint8_t occupied{}, reserved8{};
    std::uint16_t reserved16{};
    std::uint32_t reserved32{}, revision_reserved{};
    if (!reader.u8(occupied) || !reader.u8(reserved8) || !reader.u16(reserved16) ||
        !reader.u64(item.generation) || !reader.u32(item.refs) || !reader.u32(reserved32) ||
        !read_archive(item.archive) || !reader.u32(item.revision.slot) ||
        !reader.u32(revision_reserved) || !reader.u64(item.revision.generation) ||
        !reader.bytes(item.payload_digest)) return fail();
    if (occupied > 1 || reserved8 != 0 || reserved16 != 0 || reserved32 != 0 ||
        revision_reserved != 0) return fail();
    item.occupied = occupied != 0;
  }
  for (std::size_t i = 0; i < state.config.detached_claim_capacity; ++i) {
    auto& item = state.detached_claims[i];
    std::uint8_t occupied{}, reserved8{};
    std::uint16_t reserved16{};
    std::uint32_t reserved32{};
    if (!reader.u8(occupied) || !reader.u8(reserved8) || !reader.u16(reserved16) ||
        !reader.u64(item.generation) || !reader.u32(item.refs) || !reader.u32(reserved32) ||
        !read_archive(item.claim.archive) || !reader.bytes(item.claim.signer_id) ||
        !reader.u64(item.claim.producer_epoch) || !reader.u64(item.claim.producer_sequence) ||
        !reader.bytes(item.claim.payload_digest)) return fail();
    if (occupied > 1 || reserved8 != 0 || reserved16 != 0 || reserved32 != 0) return fail();
    item.occupied = occupied != 0;
    item.claim.payload_digest_available = item.occupied;
  }
  if (!reader.finish()) return fail();

  for (std::size_t i = 0; i < state.config.owner_capacity; ++i) {
    auto& owner = state.owners[i];
    if (!owner.occupied) {
      if (owner.kind != OwnerKind::kNone || owner.claim_slot != 0 || owner.claim_is_detached ||
          owner.claim_generation != 0 ||
          std::any_of(owner.id.begin(), owner.id.end(), [](std::uint8_t byte) { return byte != 0; }))
        return fail();
      continue;
    }
    if (owner.generation == 0 || owner.kind == OwnerKind::kNone ||
        owner.kind == OwnerKind::kRetainedRevision ||
        std::all_of(owner.id.begin(), owner.id.end(), [](std::uint8_t byte) { return byte == 0; }))
      return fail();
    const auto cap = owner.claim_is_detached ? state.config.detached_claim_capacity
                                             : state.config.revision_claim_capacity;
    if (owner.claim_slot >= cap) return fail();
    const auto slot = owner.claim_slot;
    const auto occupied = owner.claim_is_detached ? state.detached_claims[slot].occupied
                                                  : state.revision_claims[slot].occupied;
    if (!occupied) return fail();
    const auto claim_generation = owner.claim_is_detached
        ? state.detached_claims[slot].generation : state.revision_claims[slot].generation;
    if (owner.claim_generation == 0 || owner.claim_generation != claim_generation) return fail();
    if (state.find_owner(owner.kind, owner.id) != kEmpty) return fail();
    const auto owner_bucket = state.insertion_bucket(true, false, owner.kind, owner.id, {});
    if (owner_bucket == kTombstone || state.owner_index[owner_bucket] != kEmpty) return fail();
    state.owner_index[owner_bucket] = static_cast<std::uint32_t>(i + 1);
    ++state.live_owner_count;
    auto& refs = owner.claim_is_detached ? state.detached_claims[slot].refs
                                         : state.revision_claims[slot].refs;
    if (refs == 0) return fail();
  }
  for (std::size_t i = 0; i < state.config.revision_claim_capacity; ++i) {
    auto& claim = state.revision_claims[i];
    if (!claim.occupied) {
      if (claim.refs != 0 || claim.archive.absolute_offset != 0 || claim.archive.generation != 0 ||
          claim.archive.length != 0 ||
          std::any_of(claim.archive.digest.begin(), claim.archive.digest.end(),
                      [](std::uint8_t byte) { return byte != 0; }) ||
          claim.revision.slot != 0 || claim.revision.reserved != 0 ||
          claim.revision.generation != 0 ||
          std::any_of(claim.payload_digest.begin(), claim.payload_digest.end(),
                      [](std::uint8_t byte) { return byte != 0; })) return fail();
      continue;
    }
    if (claim.generation == 0 || claim.refs == 0 || claim.archive.generation == 0 ||
        claim.archive.length == 0 || claim.revision.generation == 0) return fail();
    RetainedState::RevisionView view{};
    if (state.retained.resolve(claim.revision, view) != RetainedState::Status::kOk ||
        view.evidence.append_log_offset != claim.archive.absolute_offset ||
        view.evidence.archive_generation != claim.archive.generation ||
        view.evidence.length != claim.archive.length || view.evidence.digest != claim.archive.digest)
      return fail();
    if (state.find_claim(false, claim.archive) != kEmpty) return fail();
    const auto bucket = state.insertion_bucket(false, false, OwnerKind::kNone, {}, claim.archive);
    if (bucket == kTombstone || state.revision_claim_index[bucket] != kEmpty) return fail();
    state.revision_claim_index[bucket] = static_cast<std::uint32_t>(i + 1);
    ++state.live_revision_claim_count;
  }
  for (std::size_t i = 0; i < state.config.detached_claim_capacity; ++i) {
    auto& claim = state.detached_claims[i];
    if (!claim.occupied) {
      if (claim.refs != 0 || claim.claim.archive.absolute_offset != 0 ||
          claim.claim.archive.generation != 0 || claim.claim.archive.length != 0 ||
          std::any_of(claim.claim.archive.digest.begin(), claim.claim.archive.digest.end(),
                      [](std::uint8_t byte) { return byte != 0; }) ||
          std::any_of(claim.claim.signer_id.begin(), claim.claim.signer_id.end(),
                      [](std::uint8_t byte) { return byte != 0; }) ||
          claim.claim.producer_epoch != 0 || claim.claim.producer_sequence != 0 ||
          std::any_of(claim.claim.payload_digest.begin(), claim.claim.payload_digest.end(),
                      [](std::uint8_t byte) { return byte != 0; }) ||
          claim.claim.revision.has_value()) return fail();
      continue;
    }
    if (claim.generation == 0 || claim.refs == 0 || claim.claim.archive.generation == 0 ||
        claim.claim.archive.length == 0 || claim.claim.producer_epoch == 0 ||
        claim.claim.producer_sequence == 0 ||
        std::all_of(claim.claim.signer_id.begin(), claim.claim.signer_id.end(),
                    [](std::uint8_t byte) { return byte == 0; })) return fail();
    if (state.find_claim(true, claim.claim.archive) != kEmpty) return fail();
    const auto other = state.find_claim(false, claim.claim.archive);
    if (other == kTombstone) return fail();
    if (other != kEmpty) {
      ClaimView existing{};
      const auto slot = other - 1;
      if (!state.fill_claim(false, slot, state.revision_claims[slot].generation, existing) ||
          !Impl::same_frame(existing, claim.claim)) return fail();
    }
    const auto bucket = state.insertion_bucket(false, true, OwnerKind::kNone, {}, claim.claim.archive);
    if (bucket == kTombstone || state.detached_claim_index[bucket] != kEmpty) return fail();
    state.detached_claim_index[bucket] = static_cast<std::uint32_t>(i + 1);
    ++state.live_detached_claim_count;
  }
  for (std::size_t i = 0; i < state.config.owner_capacity; ++i) {
    const auto& owner = state.owners[i];
    if (!owner.occupied) continue;
    const auto refs = owner.claim_is_detached ? state.detached_claims[owner.claim_slot].refs
                                              : state.revision_claims[owner.claim_slot].refs;
    std::uint32_t actual{};
    for (std::size_t j = 0; j < state.config.owner_capacity; ++j) {
      const auto& candidate = state.owners[j];
      if (candidate.occupied && candidate.claim_is_detached == owner.claim_is_detached &&
          candidate.claim_slot == owner.claim_slot) ++actual;
    }
    if (refs != actual) return fail();
  }
  for (std::size_t i = 0; i < state.config.revision_claim_capacity; ++i) {
    const auto& claim = state.revision_claims[i];
    if (!claim.occupied) continue;
    std::uint32_t actual{};
    for (std::size_t j = 0; j < state.config.owner_capacity; ++j) {
      const auto& owner = state.owners[j];
      if (owner.occupied && !owner.claim_is_detached && owner.claim_slot == i) ++actual;
    }
    if (claim.refs != actual) return fail();
  }
  for (std::size_t i = 0; i < state.config.detached_claim_capacity; ++i) {
    const auto& claim = state.detached_claims[i];
    if (!claim.occupied) continue;
    std::uint32_t actual{};
    for (std::size_t j = 0; j < state.config.owner_capacity; ++j) {
      const auto& owner = state.owners[j];
      if (owner.occupied && owner.claim_is_detached && owner.claim_slot == i) ++actual;
    }
    if (claim.refs != actual) return fail();
  }
  if (state.live_owner_count != expected_live_owners ||
      state.live_revision_claim_count != expected_live_revision_claims ||
      state.live_detached_claim_count != expected_live_detached_claims) return fail();
  --state.active_visits;
  return Status::kOk;
}

}  // namespace kargus::assess
