#include "kargus/assess/retained_state.hpp"
#include "blake3.h"

#include <algorithm>
#include <limits>
#include <new>
#include <stdexcept>

namespace kargus::assess {
namespace {

constexpr std::uint32_t kEmpty = 0;
constexpr std::uint32_t kTombstone = std::numeric_limits<std::uint32_t>::max();
constexpr std::array<std::uint8_t, 8> kCheckpointMagic{'K','R','S','T','A','T','E','1'};
constexpr std::uint32_t kCheckpointVersion = 1;

void encode_u16(std::uint16_t value, std::array<std::uint8_t, 2>& bytes) {
  bytes[0] = static_cast<std::uint8_t>(value);
  bytes[1] = static_cast<std::uint8_t>(value >> 8);
}

void encode_u32(std::uint32_t value, std::array<std::uint8_t, 4>& bytes) {
  for (std::size_t i = 0; i < bytes.size(); ++i)
    bytes[i] = static_cast<std::uint8_t>(value >> (8 * i));
}

void encode_u64(std::uint64_t value, std::array<std::uint8_t, 8>& bytes) {
  for (std::size_t i = 0; i < bytes.size(); ++i)
    bytes[i] = static_cast<std::uint8_t>(value >> (8 * i));
}

std::uint16_t decode_u16(std::span<const std::uint8_t, 2> bytes) {
  return static_cast<std::uint16_t>(bytes[0]) |
      static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[1]) << 8);
}

std::uint32_t decode_u32(std::span<const std::uint8_t, 4> bytes) {
  std::uint32_t value{};
  for (std::size_t i = 0; i < bytes.size(); ++i)
    value |= static_cast<std::uint32_t>(bytes[i]) << (8 * i);
  return value;
}

std::uint64_t decode_u64(std::span<const std::uint8_t, 8> bytes) {
  std::uint64_t value{};
  for (std::size_t i = 0; i < bytes.size(); ++i)
    value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
  return value;
}

struct CheckpointWriter {
  RetainedState::CheckpointWrite callback{};
  void* context{};
  blake3_hasher hasher{};
  bool ok{true};

  explicit CheckpointWriter(RetainedState::CheckpointWrite write, void* opaque)
      : callback(write), context(opaque) {
    blake3_hasher_init(&hasher);
  }
  bool bytes(std::span<const std::uint8_t> data) {
    if (!ok || !callback) return ok = false;
    try {
      if (!callback(context, data)) return ok = false;
    } catch (...) {
      return ok = false;
    }
    blake3_hasher_update(&hasher, data.data(), data.size());
    return true;
  }
  bool u8(std::uint8_t value) { return bytes(std::span(&value, 1)); }
  bool u16(std::uint16_t value) {
    std::array<std::uint8_t, 2> encoded{}; encode_u16(value, encoded); return bytes(encoded);
  }
  bool u32(std::uint32_t value) {
    std::array<std::uint8_t, 4> encoded{}; encode_u32(value, encoded); return bytes(encoded);
  }
  bool u64(std::uint64_t value) {
    std::array<std::uint8_t, 8> encoded{}; encode_u64(value, encoded); return bytes(encoded);
  }
  bool finish(std::span<std::uint8_t, 32> digest) {
    if (!ok || !callback) return false;
    blake3_hasher_finalize(&hasher, digest.data(), digest.size());
    try {
      return callback(context, digest);
    } catch (...) {
      return false;
    }
  }
};

struct CheckpointReader {
  RetainedState::CheckpointRead callback{};
  void* context{};
  blake3_hasher hasher{};
  bool ok{true};

  explicit CheckpointReader(RetainedState::CheckpointRead read, void* opaque)
      : callback(read), context(opaque) {
    blake3_hasher_init(&hasher);
  }
  bool bytes(std::span<std::uint8_t> data) {
    if (!ok || !callback) return ok = false;
    try {
      if (!callback(context, data)) return ok = false;
    } catch (...) {
      return ok = false;
    }
    blake3_hasher_update(&hasher, data.data(), data.size());
    return true;
  }
  bool u8(std::uint8_t& value) { return bytes(std::span(&value, 1)); }
  bool u16(std::uint16_t& value) {
    std::array<std::uint8_t, 2> encoded{};
    if (!bytes(encoded)) return false;
    value = decode_u16(encoded);
    return true;
  }
  bool u32(std::uint32_t& value) {
    std::array<std::uint8_t, 4> encoded{};
    if (!bytes(encoded)) return false;
    value = decode_u32(encoded);
    return true;
  }
  bool u64(std::uint64_t& value) {
    std::array<std::uint8_t, 8> encoded{};
    if (!bytes(encoded)) return false;
    value = decode_u64(encoded);
    return true;
  }
  bool finish(std::span<std::uint8_t, 32> expected) {
    if (!ok || !callback) return false;
    try {
      if (!callback(context, expected)) return false;
    } catch (...) {
      return false;
    }
    std::array<std::uint8_t, 32> actual{};
    blake3_hasher_finalize(&hasher, actual.data(), actual.size());
    return std::equal(actual.begin(), actual.end(), expected.begin());
  }
};

bool checkpoint_add_size(std::size_t& total, std::size_t count, std::size_t item_size) {
  if (item_size != 0 && count > (std::numeric_limits<std::size_t>::max() - total) / item_size)
    return false;
  total += count * item_size;
  return true;
}

std::size_t table_size(std::size_t capacity) {
  if (capacity == 0 || capacity > std::numeric_limits<std::uint32_t>::max() - 1 ||
      capacity > std::numeric_limits<std::size_t>::max() / 2) return 0;
  std::size_t size = 2;
  while (size < capacity * 2 && size <= std::numeric_limits<std::size_t>::max() / 2) {
    size *= 2;
  }
  return size;
}

RetainedState::Config checked_config(const RetainedState::Config& config) {
  const auto maximum = static_cast<std::size_t>(
      (static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1) / 4);
  const bool boot_id_present = std::any_of(config.local_boot_id.begin(), config.local_boot_id.end(),
                                           [](std::uint8_t byte) { return byte != 0; });
  if (config.lifetime_capacity == 0 || config.revision_capacity == 0 ||
      config.resource_capacity == 0 || config.lifetime_capacity > maximum ||
      config.revision_capacity > maximum || config.resource_capacity > maximum ||
      config.signer_capacity == 0 || config.signer_capacity > RetainedState::kMaxSignerDomains ||
      !boot_id_present ||
      config.reclaim_scan_budget == 0 || config.reclaim_revision_budget == 0 ||
      config.lifetime_capacity > std::numeric_limits<std::size_t>::max() / 2 ||
      config.revision_capacity > std::numeric_limits<std::size_t>::max() / 2 ||
      config.resource_capacity > std::numeric_limits<std::size_t>::max() / 2 ||
      config.signer_capacity > std::numeric_limits<std::size_t>::max() / 2)
    throw std::invalid_argument("retained-state capacities and reclaim budgets must be bounded and nonzero");
  const bool zero_key = std::all_of(config.index_hash_key.begin(), config.index_hash_key.end(),
                                    [](std::uint8_t byte) { return byte == 0; });
  if (zero_key && !config.test_only_allow_zero_index_key)
    throw std::invalid_argument("retained-state requires a per-instance index hash key");
  return config;
}

constexpr std::size_t kProbeBudget = RetainedState::kMaxIndexProbes;

void hash_u64(blake3_hasher& hasher, std::uint64_t value) {
  std::array<std::uint8_t, 8> encoded{};
  for (std::size_t i = 0; i < encoded.size(); ++i)
    encoded[i] = static_cast<std::uint8_t>(value >> (i * 8));
  blake3_hasher_update(&hasher, encoded.data(), encoded.size());
}

std::uint64_t finish_hash(blake3_hasher& hasher) {
  std::array<std::uint8_t, BLAKE3_OUT_LEN> digest{};
  blake3_hasher_finalize(&hasher, digest.data(), digest.size());
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < sizeof(value); ++i)
    value |= static_cast<std::uint64_t>(digest[i]) << (i * 8);
  return value;
}

bool same_evidence(const RetainedState::EvidenceRef& left,
                   const RetainedState::EvidenceRef& right,
                   const RetainedState::SignerId& left_signer,
                   const RetainedState::SignerId& right_signer) {
  return left.producer_epoch == right.producer_epoch &&
         left.sequence == right.sequence &&
         left_signer == right_signer;
}

}  // namespace

struct RetainedState::Impl {
  struct Lifetime {
    Anchor anchor{};
    std::uint64_t generation{};
    std::uint64_t exit_ns{};
    std::uint64_t latest_observed_ns{};
    std::uint32_t latest_revision{};
    std::uint32_t anchor_index_slot{};
    std::uint16_t pins[static_cast<std::size_t>(PinKind::kCount)]{};
    bool occupied{};
    bool has_verified_exit{};
    bool reclaiming{};
    // Sticky: at least one observation established this anchor without proving
    // the complete earlier execution history.
    bool context_incomplete{};
  };
  struct Revision {
    EvidenceRef evidence{};
    std::uint64_t generation{};
    std::uint64_t observed_ns{};
    std::uint32_t owner_slot{};
    std::uint32_t previous_revision{};
    std::uint32_t signer_slot{};
    std::uint32_t resource_slot{};
    std::uint32_t evidence_index_slot{};
    std::uint16_t pins[static_cast<std::size_t>(PinKind::kCount)]{};
    bool occupied{};
    bool archive_reference_owned{};
  };
  struct Resource {
    std::array<std::uint8_t, kMaxResourceBytes> bytes{};
    std::uint64_t hash{};
    std::uint16_t length{};
    std::uint32_t refs{};
    std::uint32_t index_slot{};
    bool occupied{};
  };
  struct Signer {
    SignerId id{};
    std::uint64_t hash{};
    std::uint32_t refs{};
    std::uint32_t index_slot{};
    bool occupied{};
  };
  struct Pending {
    ExecInput input{};
    std::array<std::uint8_t, kMaxResourceBytes> resource{};
    std::uint16_t resource_length{};
    std::uint32_t lifetime_slot{};
    std::uint32_t revision_slot{};
    std::uint32_t resource_slot{};
    std::uint32_t signer_slot{};
    std::uint32_t anchor_index_slot{};
    std::uint32_t evidence_index_slot{};
    std::uint32_t resource_index_slot{};
    std::uint32_t signer_index_slot{};
    bool new_lifetime{};
    bool new_resource{};
    bool new_signer{};
    std::uint64_t token{};
    bool active{};
    bool exit_transaction{};
    bool lifetime_transaction{};
    Anchor exit_anchor{};
    std::uint64_t exit_ns{};
    std::array<Anchor, 2> lifetime_anchors{};
    std::array<std::uint64_t, 2> lifetime_observed_ns{};
    std::array<std::uint32_t, 2> lifetime_slots{};
    std::array<std::uint32_t, 2> lifetime_anchor_buckets{};
    std::array<bool, 2> new_lifetimes{};
    std::uint8_t lifetime_count{};
  };
  enum class LookupKind : std::uint8_t { kFound, kNotFound, kProbeLimit };
  struct Lookup {
    LookupKind kind{LookupKind::kNotFound};
    std::uint32_t slot{kTombstone};
  };

  Config config;
  std::unique_ptr<Lifetime[]> lifetimes;
  std::unique_ptr<Revision[]> revisions;
  std::unique_ptr<Resource[]> resources;
  std::unique_ptr<Signer[]> signers;
  std::unique_ptr<std::uint32_t[]> free_lifetime_slots;
  std::unique_ptr<std::uint32_t[]> free_revision_slots;
  std::unique_ptr<std::uint32_t[]> free_resource_slots;
  std::unique_ptr<std::uint32_t[]> free_signer_slots;
  std::unique_ptr<std::uint32_t[]> anchor_index;
  std::unique_ptr<std::uint32_t[]> evidence_index;
  std::unique_ptr<std::uint32_t[]> resource_index;
  std::unique_ptr<std::uint32_t[]> signer_index;
  std::size_t anchor_index_size{};
  std::size_t evidence_index_size{};
  std::size_t resource_index_size{};
  std::size_t signer_index_size{};
  std::size_t live_lifetime_count{};
  std::size_t live_revision_count{};
  std::size_t available_lifetime_slots{};
  std::size_t available_revision_slots{};
  std::size_t available_resource_slots{};
  std::size_t available_signer_slots{};
  std::size_t reclaim_cursor{};
  std::uint32_t reclaim_lifetime_slot{kTombstone};
  std::size_t last_revision_work{};
  std::uint64_t next_generation{1};
  std::uint64_t next_token{1};
  std::uint64_t last_boottime{};
  std::uint64_t last_reclaim_boottime{};
  Status reclaim_status{Status::kOk};
  Pending pending{};

  explicit Impl(const Config& cfg)
      : config(checked_config(cfg)),
        lifetimes(new (std::nothrow) Lifetime[config.lifetime_capacity]),
        revisions(new (std::nothrow) Revision[config.revision_capacity]),
        resources(new (std::nothrow) Resource[config.resource_capacity]),
        signers(new (std::nothrow) Signer[config.signer_capacity]),
        free_lifetime_slots(new (std::nothrow) std::uint32_t[config.lifetime_capacity]),
        free_revision_slots(new (std::nothrow) std::uint32_t[config.revision_capacity]),
        free_resource_slots(new (std::nothrow) std::uint32_t[config.resource_capacity]),
        free_signer_slots(new (std::nothrow) std::uint32_t[config.signer_capacity]),
        anchor_index_size(table_size(config.lifetime_capacity)),
        evidence_index_size(table_size(config.revision_capacity)),
        resource_index_size(table_size(config.resource_capacity)),
        signer_index_size(table_size(config.signer_capacity)),
        available_lifetime_slots(config.lifetime_capacity),
        available_revision_slots(config.revision_capacity),
        available_resource_slots(config.resource_capacity),
        available_signer_slots(config.signer_capacity) {
    anchor_index.reset(new (std::nothrow) std::uint32_t[anchor_index_size]{});
    evidence_index.reset(new (std::nothrow) std::uint32_t[evidence_index_size]{});
    resource_index.reset(new (std::nothrow) std::uint32_t[resource_index_size]{});
    signer_index.reset(new (std::nothrow) std::uint32_t[signer_index_size]{});
    if (!lifetimes || !revisions || !resources || !free_lifetime_slots ||
        !free_revision_slots || !free_resource_slots || !signers || !free_signer_slots ||
        !anchor_index || !evidence_index || !resource_index || !signer_index) {
      throw std::bad_alloc();
    }
    for (std::uint32_t i = 0; i < config.lifetime_capacity; ++i) free_lifetime_slots[i] = i;
    for (std::uint32_t i = 0; i < config.revision_capacity; ++i) free_revision_slots[i] = i;
    for (std::uint32_t i = 0; i < config.resource_capacity; ++i) free_resource_slots[i] = i;
    for (std::uint32_t i = 0; i < config.signer_capacity; ++i) free_signer_slots[i] = i;
  }

  template <typename Value, typename Equal>
  Lookup find(const std::uint32_t* index, std::size_t size,
              std::uint64_t hash, Equal equal, const Value& value) const {
    auto slot = static_cast<std::size_t>(hash) & (size - 1);
    for (std::size_t n = 0; n < kProbeBudget; ++n, slot = (slot + 1) & (size - 1)) {
      const auto entry = index[slot];
      if (entry == kEmpty) return {LookupKind::kNotFound, kTombstone};
      if (entry == kTombstone) continue;
      const auto found = entry - 1;
      if (equal(found, value)) return {LookupKind::kFound, found};
    }
    return {LookupKind::kProbeLimit, kTombstone};
  }

  std::uint32_t insert_bucket(const std::uint32_t* index, std::size_t size,
                              std::uint64_t hash) const {
    auto slot = static_cast<std::size_t>(hash) & (size - 1);
    std::size_t first_tombstone = size;
    for (std::size_t n = 0; n < kProbeBudget; ++n, slot = (slot + 1) & (size - 1)) {
      if (index[slot] == kTombstone && first_tombstone == size) first_tombstone = slot;
      if (index[slot] == kEmpty) {
        return static_cast<std::uint32_t>(first_tombstone == size ? slot : first_tombstone);
      }
    }
    return kTombstone;
  }

  std::uint32_t insert_bucket_avoiding(const std::uint32_t* index, std::size_t size,
      std::uint64_t hash, std::uint32_t avoid_bucket) const {
    auto slot = static_cast<std::size_t>(hash) & (size - 1);
    std::size_t first_tombstone = size;
    for (std::size_t n = 0; n < kProbeBudget; ++n, slot = (slot + 1) & (size - 1)) {
      if (slot == avoid_bucket) continue;
      if (index[slot] == kTombstone && first_tombstone == size) first_tombstone = slot;
      if (index[slot] == kEmpty) {
        return static_cast<std::uint32_t>(first_tombstone == size ? slot : first_tombstone);
      }
    }
    return kTombstone;
  }

  static void insert_at(std::uint32_t* index, std::uint32_t bucket,
                        std::uint32_t value_slot) {
    index[bucket] = value_slot + 1;
  }

  static void erase_at(std::uint32_t* index, std::uint32_t bucket) {
    index[bucket] = kTombstone;
  }

  std::uint64_t hash_anchor(const Anchor& anchor) const {
    blake3_hasher hasher;
    blake3_hasher_init_keyed(&hasher, config.index_hash_key.data());
    static constexpr char domain[] = "kargus.retained.anchor.v1";
    blake3_hasher_update(&hasher, domain, sizeof(domain));
    blake3_hasher_update(&hasher, anchor.host_boot_id.data(), anchor.host_boot_id.size());
    blake3_hasher_update(&hasher, anchor.cgroup_id.data(), anchor.cgroup_id.size());
    hash_u64(hasher, anchor.birth_boottime_ns);
    hash_u64(hasher, anchor.host_pid);
    hash_u64(hasher, anchor.mount_namespace_id);
    return finish_hash(hasher);
  }
  std::uint64_t hash_resource(const std::uint8_t* bytes, std::size_t length) const {
    blake3_hasher hasher;
    blake3_hasher_init_keyed(&hasher, config.index_hash_key.data());
    static constexpr char domain[] = "kargus.retained.resource.v1";
    blake3_hasher_update(&hasher, domain, sizeof(domain));
    hash_u64(hasher, length);
    blake3_hasher_update(&hasher, bytes, length);
    return finish_hash(hasher);
  }
  std::uint64_t hash_signer(const SignerId& signer) const {
    blake3_hasher hasher;
    blake3_hasher_init_keyed(&hasher, config.index_hash_key.data());
    static constexpr char domain[] = "kargus.retained.signer.v1";
    blake3_hasher_update(&hasher, domain, sizeof(domain));
    blake3_hasher_update(&hasher, signer.data(), signer.size());
    return finish_hash(hasher);
  }
  std::uint64_t hash_evidence(const EvidenceRef& ref, const SignerId& signer) const {
    blake3_hasher hasher;
    blake3_hasher_init_keyed(&hasher, config.index_hash_key.data());
    static constexpr char domain[] = "kargus.retained.evidence.v1";
    blake3_hasher_update(&hasher, domain, sizeof(domain));
    hash_u64(hasher, ref.producer_epoch);
    hash_u64(hasher, ref.sequence);
    blake3_hasher_update(&hasher, signer.data(), signer.size());
    return finish_hash(hasher);
  }

  Lookup find_anchor(const Anchor& anchor) const {
    const auto hash = hash_anchor(anchor);
    return find(anchor_index.get(), anchor_index_size, hash,
      [this](std::uint32_t i, const Anchor& needle) {
        return lifetimes[i].occupied && lifetimes[i].anchor == needle;
      }, anchor);
  }
  Lookup find_resource(const std::uint8_t* bytes, std::size_t length) const {
    const auto hash = hash_resource(bytes, length);
    return find(resource_index.get(), resource_index_size, hash,
      [this](std::uint32_t i, const std::pair<const std::uint8_t*, std::size_t>& needle) {
        const auto& resource = resources[i];
        return resource.occupied && resource.length == needle.second &&
               std::equal(resource.bytes.begin(), resource.bytes.begin() + resource.length,
                          needle.first);
      }, std::pair<const std::uint8_t*, std::size_t>{bytes, length});
  }
  Lookup find_signer(const SignerId& signer) const {
    const auto hash = hash_signer(signer);
    return find(signer_index.get(), signer_index_size, hash,
      [this](std::uint32_t i, const SignerId& needle) {
        return signers[i].occupied && signers[i].id == needle;
      }, signer);
  }
  Lookup find_evidence(const EvidenceRef& evidence, const SignerId& signer) const {
    const auto hash = hash_evidence(evidence, signer);
    return find(evidence_index.get(), evidence_index_size, hash,
      [this, &signer](std::uint32_t i, const EvidenceRef& needle) {
        const auto& revision = revisions[i];
        return revision.occupied && same_evidence(revision.evidence, needle,
             signers[revision.signer_slot].id, signer);
      }, evidence);
  }
  static bool pinned(const std::uint16_t* pins) {
    for (std::size_t i = 0; i < static_cast<std::size_t>(PinKind::kCount); ++i)
      if (pins[i] != 0) return true;
    return false;
  }

  void reset_pristine() noexcept {
    std::fill_n(lifetimes.get(), config.lifetime_capacity, Lifetime{});
    std::fill_n(revisions.get(), config.revision_capacity, Revision{});
    std::fill_n(resources.get(), config.resource_capacity, Resource{});
    std::fill_n(signers.get(), config.signer_capacity, Signer{});
    std::fill_n(anchor_index.get(), anchor_index_size, 0U);
    std::fill_n(evidence_index.get(), evidence_index_size, 0U);
    std::fill_n(resource_index.get(), resource_index_size, 0U);
    std::fill_n(signer_index.get(), signer_index_size, 0U);
    for (std::uint32_t i = 0; i < config.lifetime_capacity; ++i) free_lifetime_slots[i] = i;
    for (std::uint32_t i = 0; i < config.revision_capacity; ++i) free_revision_slots[i] = i;
    for (std::uint32_t i = 0; i < config.resource_capacity; ++i) free_resource_slots[i] = i;
    for (std::uint32_t i = 0; i < config.signer_capacity; ++i) free_signer_slots[i] = i;
    live_lifetime_count = 0;
    live_revision_count = 0;
    available_lifetime_slots = config.lifetime_capacity;
    available_revision_slots = config.revision_capacity;
    available_resource_slots = config.resource_capacity;
    available_signer_slots = config.signer_capacity;
    reclaim_cursor = 0;
    reclaim_lifetime_slot = kTombstone;
    last_revision_work = 0;
    next_generation = 1;
    next_token = 1;
    last_boottime = 0;
    last_reclaim_boottime = 0;
    reclaim_status = Status::kOk;
    pending = {};
  }
};

RetainedState::RetainedState(const Config& config) : impl_(std::make_unique<Impl>(config)) {}
RetainedState::~RetainedState() = default;

std::optional<std::size_t> RetainedState::required_allocation_bytes(
    const Config& config) noexcept {
  const auto maximum = static_cast<std::size_t>(
      (static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1) / 4);
  const bool boot_id_present = std::any_of(config.local_boot_id.begin(), config.local_boot_id.end(),
                                           [](std::uint8_t byte) { return byte != 0; });
  const bool zero_key = std::all_of(config.index_hash_key.begin(), config.index_hash_key.end(),
                                    [](std::uint8_t byte) { return byte == 0; });
  if (config.lifetime_capacity == 0 || config.revision_capacity == 0 ||
      config.resource_capacity == 0 || config.lifetime_capacity > maximum ||
      config.revision_capacity > maximum || config.resource_capacity > maximum ||
      config.signer_capacity == 0 || config.signer_capacity > kMaxSignerDomains ||
      !boot_id_present || config.reclaim_scan_budget == 0 ||
      config.reclaim_revision_budget == 0 ||
      config.lifetime_capacity > std::numeric_limits<std::size_t>::max() / 2 ||
      config.revision_capacity > std::numeric_limits<std::size_t>::max() / 2 ||
      config.resource_capacity > std::numeric_limits<std::size_t>::max() / 2 ||
      config.signer_capacity > std::numeric_limits<std::size_t>::max() / 2 ||
      (zero_key && !config.test_only_allow_zero_index_key)) return std::nullopt;

  const auto anchor_index_size = table_size(config.lifetime_capacity);
  const auto evidence_index_size = table_size(config.revision_capacity);
  const auto resource_index_size = table_size(config.resource_capacity);
  const auto signer_index_size = table_size(config.signer_capacity);
  if (anchor_index_size == 0 || evidence_index_size == 0 || resource_index_size == 0 ||
      signer_index_size == 0) return std::nullopt;

  std::size_t total = sizeof(RetainedState);
  if (!checkpoint_add_size(total, 1, sizeof(Impl)) ||
      !checkpoint_add_size(total, config.lifetime_capacity, sizeof(Impl::Lifetime)) ||
      !checkpoint_add_size(total, config.revision_capacity, sizeof(Impl::Revision)) ||
      !checkpoint_add_size(total, config.resource_capacity, sizeof(Impl::Resource)) ||
      !checkpoint_add_size(total, config.signer_capacity, sizeof(Impl::Signer)) ||
      !checkpoint_add_size(total, config.lifetime_capacity, sizeof(std::uint32_t)) ||
      !checkpoint_add_size(total, config.revision_capacity, sizeof(std::uint32_t)) ||
      !checkpoint_add_size(total, config.resource_capacity, sizeof(std::uint32_t)) ||
      !checkpoint_add_size(total, config.signer_capacity, sizeof(std::uint32_t)) ||
      !checkpoint_add_size(total, anchor_index_size, sizeof(std::uint32_t)) ||
      !checkpoint_add_size(total, evidence_index_size, sizeof(std::uint32_t)) ||
      !checkpoint_add_size(total, resource_index_size, sizeof(std::uint32_t)) ||
      !checkpoint_add_size(total, signer_index_size, sizeof(std::uint32_t)))
    return std::nullopt;
  return total;
}

std::size_t RetainedState::checkpoint_bytes() const noexcept {
  const auto& state = *impl_;
  std::size_t total = 8 + 4 + 8 + kBootIdBytes + 6 * 8 + 13 * 8 + 1 + 32;
  if (!checkpoint_add_size(total, state.config.lifetime_capacity, 90) ||
      !checkpoint_add_size(total, state.config.revision_capacity, 112) ||
      !checkpoint_add_size(total, state.config.resource_capacity, 519) ||
      !checkpoint_add_size(total, state.config.signer_capacity, 37) ||
      !checkpoint_add_size(total, state.config.lifetime_capacity, 4) ||
      !checkpoint_add_size(total, state.config.revision_capacity, 4) ||
      !checkpoint_add_size(total, state.config.resource_capacity, 4) ||
      !checkpoint_add_size(total, state.config.signer_capacity, 4)) return 0;
  return total;
}

RetainedState::Status RetainedState::write_checkpoint(CheckpointWrite callback,
                                                       void* context) const {
  const auto& state = *impl_;
  if (!callback) return Status::kIncomplete;
  if (state.pending.active) return Status::kIncomplete;
  const auto total_bytes = checkpoint_bytes();
  if (total_bytes == 0) return Status::kResourceLimit;
  CheckpointWriter writer(callback, context);
  if (!writer.bytes(kCheckpointMagic) || !writer.u32(kCheckpointVersion) ||
      !writer.u64(total_bytes) || !writer.bytes(state.config.local_boot_id) ||
      !writer.u64(state.config.lifetime_capacity) ||
      !writer.u64(state.config.revision_capacity) ||
      !writer.u64(state.config.resource_capacity) ||
      !writer.u64(state.config.signer_capacity) ||
      !writer.u64(state.config.reclaim_scan_budget) ||
      !writer.u64(state.config.reclaim_revision_budget) ||
      !writer.u64(state.available_lifetime_slots) ||
      !writer.u64(state.available_revision_slots) ||
      !writer.u64(state.available_resource_slots) ||
      !writer.u64(state.available_signer_slots) ||
      !writer.u64(state.live_lifetime_count) || !writer.u64(state.live_revision_count) ||
      !writer.u64(state.reclaim_cursor) || !writer.u64(state.reclaim_lifetime_slot) ||
      !writer.u64(state.last_revision_work) || !writer.u64(state.next_generation) ||
      !writer.u64(state.next_token) || !writer.u64(state.last_boottime) ||
      !writer.u64(state.last_reclaim_boottime) ||
      !writer.u8(static_cast<std::uint8_t>(state.reclaim_status)))
    return Status::kIncomplete;

  for (std::size_t i = 0; i < state.config.lifetime_capacity; ++i) {
    const auto& item = state.lifetimes[i];
    const auto occupied = static_cast<std::uint8_t>(item.occupied);
    if (!writer.u8(occupied) || !writer.bytes(item.anchor.host_boot_id) ||
        !writer.bytes(item.anchor.cgroup_id) || !writer.u64(item.anchor.birth_boottime_ns) ||
        !writer.u32(item.anchor.host_pid) || !writer.u64(item.anchor.mount_namespace_id) ||
        !writer.u64(item.generation) || !writer.u64(item.exit_ns) ||
        !writer.u64(item.latest_observed_ns) || !writer.u32(item.latest_revision))
      return Status::kIncomplete;
    for (const auto pin : item.pins) if (!writer.u16(pin)) return Status::kIncomplete;
    if (!writer.u8(static_cast<std::uint8_t>(item.has_verified_exit)) ||
        !writer.u8(static_cast<std::uint8_t>(item.reclaiming)) ||
        !writer.u8(static_cast<std::uint8_t>(item.context_incomplete)))
      return Status::kIncomplete;
  }
  for (std::size_t i = 0; i < state.config.revision_capacity; ++i) {
    const auto& item = state.revisions[i];
    if (!writer.u8(static_cast<std::uint8_t>(item.occupied)) ||
        !writer.u64(item.evidence.append_log_offset) ||
        !writer.u64(item.evidence.archive_generation) || !writer.u32(item.evidence.length) ||
        !writer.u32(item.evidence.reserved) || !writer.u64(item.evidence.producer_epoch) ||
        !writer.u64(item.evidence.sequence) || !writer.bytes(item.evidence.digest) ||
        !writer.u64(item.generation) || !writer.u64(item.observed_ns) ||
        !writer.u32(item.owner_slot) || !writer.u32(item.previous_revision) ||
        !writer.u32(item.signer_slot) || !writer.u32(item.resource_slot))
      return Status::kIncomplete;
    for (const auto pin : item.pins) if (!writer.u16(pin)) return Status::kIncomplete;
    if (!writer.u8(static_cast<std::uint8_t>(item.archive_reference_owned)))
      return Status::kIncomplete;
  }
  for (std::size_t i = 0; i < state.config.resource_capacity; ++i) {
    const auto& item = state.resources[i];
    if (!writer.u8(static_cast<std::uint8_t>(item.occupied)) || !writer.u16(item.length) ||
        !writer.bytes(item.bytes) || !writer.u32(item.refs)) return Status::kIncomplete;
  }
  for (std::size_t i = 0; i < state.config.signer_capacity; ++i) {
    const auto& item = state.signers[i];
    if (!writer.u8(static_cast<std::uint8_t>(item.occupied)) || !writer.bytes(item.id) ||
        !writer.u32(item.refs)) return Status::kIncomplete;
  }
  for (std::size_t i = 0; i < state.config.lifetime_capacity; ++i)
    if (!writer.u32(state.free_lifetime_slots[i])) return Status::kIncomplete;
  for (std::size_t i = 0; i < state.config.revision_capacity; ++i)
    if (!writer.u32(state.free_revision_slots[i])) return Status::kIncomplete;
  for (std::size_t i = 0; i < state.config.resource_capacity; ++i)
    if (!writer.u32(state.free_resource_slots[i])) return Status::kIncomplete;
  for (std::size_t i = 0; i < state.config.signer_capacity; ++i)
    if (!writer.u32(state.free_signer_slots[i])) return Status::kIncomplete;
  std::array<std::uint8_t, 32> checksum{};
  return writer.finish(checksum) ? Status::kOk : Status::kIncomplete;
}

std::uint64_t RetainedState::recovery_time_floor() const noexcept {
  return std::max(impl_->last_boottime, impl_->last_reclaim_boottime);
}

RetainedState::Status RetainedState::restore_checkpoint(CheckpointRead callback,
                                                         void* context) {
  auto& state = *impl_;
  if (!callback || state.pending.active || state.live_lifetime_count != 0 ||
      state.live_revision_count != 0 || state.next_generation != 1 ||
      state.next_token != 1 || state.reclaim_cursor != 0 ||
      state.reclaim_lifetime_slot != kTombstone || state.last_revision_work != 0 ||
      state.reclaim_status != Status::kOk ||
      state.last_boottime != 0 || state.last_reclaim_boottime != 0 ||
      state.available_lifetime_slots != state.config.lifetime_capacity ||
      state.available_revision_slots != state.config.revision_capacity ||
      state.available_resource_slots != state.config.resource_capacity ||
      state.available_signer_slots != state.config.signer_capacity)
    return Status::kIncomplete;

  auto fail = [&](Status status) {
    state.reset_pristine();
    return status;
  };
  CheckpointReader reader(callback, context);
  std::array<std::uint8_t, 8> magic{};
  std::uint32_t version{};
  std::uint64_t byte_count{};
  std::array<std::uint8_t, kBootIdBytes> boot{};
  std::uint64_t capacities[6]{};
  std::uint64_t metadata[13]{};
  std::uint8_t reclaim_status{};
  if (!reader.bytes(magic) || !reader.u32(version) || !reader.u64(byte_count) ||
      !reader.bytes(boot) ||
      !reader.u64(capacities[0]) || !reader.u64(capacities[1]) ||
      !reader.u64(capacities[2]) || !reader.u64(capacities[3]) ||
      !reader.u64(capacities[4]) || !reader.u64(capacities[5]))
    return Status::kIncomplete;
  if (magic != kCheckpointMagic || version != kCheckpointVersion)
    return Status::kIncomplete;
  if (boot != state.config.local_boot_id) return Status::kWrongBoot;
  const std::uint64_t expected_capacities[] = {
      state.config.lifetime_capacity, state.config.revision_capacity,
      state.config.resource_capacity, state.config.signer_capacity,
      state.config.reclaim_scan_budget, state.config.reclaim_revision_budget};
  if (!std::equal(capacities, capacities + 6, expected_capacities))
    return Status::kResourceLimit;
  if (byte_count != checkpoint_bytes()) return Status::kIncomplete;
  for (auto& value : metadata) if (!reader.u64(value)) return Status::kIncomplete;
  if (!reader.u8(reclaim_status)) return Status::kIncomplete;
  if (metadata[0] > state.config.lifetime_capacity ||
      metadata[1] > state.config.revision_capacity ||
      metadata[2] > state.config.resource_capacity ||
      metadata[3] > state.config.signer_capacity ||
      metadata[4] > state.config.lifetime_capacity ||
      metadata[5] > state.config.revision_capacity ||
      metadata[6] >= state.config.lifetime_capacity ||
      metadata[8] > state.config.reclaim_revision_budget || metadata[9] == 0 ||
      metadata[10] == 0 ||
      reclaim_status > static_cast<std::uint8_t>(Status::kConflict))
    return Status::kIncomplete;

  state.available_lifetime_slots = static_cast<std::size_t>(metadata[0]);
  state.available_revision_slots = static_cast<std::size_t>(metadata[1]);
  state.available_resource_slots = static_cast<std::size_t>(metadata[2]);
  state.available_signer_slots = static_cast<std::size_t>(metadata[3]);
  state.live_lifetime_count = static_cast<std::size_t>(metadata[4]);
  state.live_revision_count = static_cast<std::size_t>(metadata[5]);
  state.reclaim_cursor = static_cast<std::size_t>(metadata[6]);
  if (metadata[7] != kTombstone && metadata[7] >= state.config.lifetime_capacity)
    return fail(Status::kIncomplete);
  state.reclaim_lifetime_slot = static_cast<std::uint32_t>(metadata[7]);
  state.last_revision_work = static_cast<std::size_t>(metadata[8]);
  state.next_generation = metadata[9];
  state.next_token = metadata[10];
  state.last_boottime = metadata[11];
  state.last_reclaim_boottime = metadata[12];
  state.reclaim_status = static_cast<Status>(reclaim_status);

  auto read_bool = [&](bool& value) {
    std::uint8_t encoded{};
    if (!reader.u8(encoded) || encoded > 1) return false;
    value = encoded != 0;
    return true;
  };
  std::size_t lifetime_count{};
  std::size_t revision_count{};
  std::size_t resource_count{};
  std::size_t signer_count{};
  for (std::size_t i = 0; i < state.config.lifetime_capacity; ++i) {
    auto& item = state.lifetimes[i];
    item = {};
    if (!read_bool(item.occupied) || !reader.bytes(item.anchor.host_boot_id) ||
        !reader.bytes(item.anchor.cgroup_id) || !reader.u64(item.anchor.birth_boottime_ns) ||
        !reader.u32(item.anchor.host_pid) || !reader.u64(item.anchor.mount_namespace_id) ||
        !reader.u64(item.generation) || !reader.u64(item.exit_ns) ||
        !reader.u64(item.latest_observed_ns) || !reader.u32(item.latest_revision))
      return fail(Status::kIncomplete);
    for (auto& pin : item.pins) if (!reader.u16(pin)) return fail(Status::kIncomplete);
    if (!read_bool(item.has_verified_exit) || !read_bool(item.reclaiming) ||
        !read_bool(item.context_incomplete)) return fail(Status::kIncomplete);
    if (item.occupied) ++lifetime_count;
  }
  for (std::size_t i = 0; i < state.config.revision_capacity; ++i) {
    auto& item = state.revisions[i];
    item = {};
    if (!read_bool(item.occupied) || !reader.u64(item.evidence.append_log_offset) ||
        !reader.u64(item.evidence.archive_generation) || !reader.u32(item.evidence.length) ||
        !reader.u32(item.evidence.reserved) || !reader.u64(item.evidence.producer_epoch) ||
        !reader.u64(item.evidence.sequence) || !reader.bytes(item.evidence.digest) ||
        !reader.u64(item.generation) || !reader.u64(item.observed_ns) ||
        !reader.u32(item.owner_slot) || !reader.u32(item.previous_revision) ||
        !reader.u32(item.signer_slot) || !reader.u32(item.resource_slot))
      return fail(Status::kIncomplete);
    for (auto& pin : item.pins) if (!reader.u16(pin)) return fail(Status::kIncomplete);
    if (!read_bool(item.archive_reference_owned)) return fail(Status::kIncomplete);
    if (item.occupied) ++revision_count;
  }
  for (std::size_t i = 0; i < state.config.resource_capacity; ++i) {
    auto& item = state.resources[i];
    item = {};
    std::uint32_t expected_refs{};
    if (!read_bool(item.occupied) || !reader.u16(item.length) ||
        !reader.bytes(item.bytes) || !reader.u32(expected_refs)) return fail(Status::kIncomplete);
    item.refs = expected_refs;
    if (item.occupied) ++resource_count;
  }
  for (std::size_t i = 0; i < state.config.signer_capacity; ++i) {
    auto& item = state.signers[i];
    item = {};
    std::uint32_t expected_refs{};
    if (!read_bool(item.occupied) || !reader.bytes(item.id) || !reader.u32(expected_refs))
      return fail(Status::kIncomplete);
    item.refs = expected_refs;
    if (item.occupied) ++signer_count;
  }
  for (std::size_t i = 0; i < state.config.lifetime_capacity; ++i)
    if (!reader.u32(state.free_lifetime_slots[i])) return fail(Status::kIncomplete);
  for (std::size_t i = 0; i < state.config.revision_capacity; ++i)
    if (!reader.u32(state.free_revision_slots[i])) return fail(Status::kIncomplete);
  for (std::size_t i = 0; i < state.config.resource_capacity; ++i)
    if (!reader.u32(state.free_resource_slots[i])) return fail(Status::kIncomplete);
  for (std::size_t i = 0; i < state.config.signer_capacity; ++i)
    if (!reader.u32(state.free_signer_slots[i])) return fail(Status::kIncomplete);
  std::array<std::uint8_t, 32> checksum{};
  if (!reader.finish(checksum)) return fail(Status::kIncomplete);

  if (lifetime_count != state.live_lifetime_count || revision_count != state.live_revision_count ||
      lifetime_count + state.available_lifetime_slots != state.config.lifetime_capacity ||
      revision_count + state.available_revision_slots != state.config.revision_capacity ||
      resource_count + state.available_resource_slots != state.config.resource_capacity ||
      signer_count + state.available_signer_slots != state.config.signer_capacity ||
      state.reclaim_cursor >= state.config.lifetime_capacity ||
      (state.reclaim_lifetime_slot != kTombstone &&
       !state.lifetimes[state.reclaim_lifetime_slot].reclaiming))
    return fail(Status::kIncomplete);

  // Validate exact free-stack order and use the preallocated index tables as
  // temporary per-slot counters. These arrays are cleared before hash indexes
  // are rebuilt with this instance's private index key.
  std::fill_n(state.anchor_index.get(), state.anchor_index_size, 0U);
  std::fill_n(state.evidence_index.get(), state.evidence_index_size, 0U);
  std::fill_n(state.resource_index.get(), state.resource_index_size, 0U);
  std::fill_n(state.signer_index.get(), state.signer_index_size, 0U);
  auto validate_free = [&](const std::uint32_t* free_slots, std::size_t available,
                           std::size_t capacity, const auto& records,
                           std::uint32_t* scratch, std::size_t scratch_size) {
    if (capacity > scratch_size) return false;
    std::fill_n(scratch, scratch_size, 0U);
    for (std::size_t i = 0; i < available; ++i) {
      const auto slot = free_slots[i];
      if (slot >= capacity || records[slot].occupied || scratch[slot] != 0)
        return false;
      scratch[slot] = slot + 1;
    }
    std::size_t free_count{};
    for (std::size_t i = 0; i < capacity; ++i) if (!records[i].occupied) ++free_count;
    return free_count == available;
  };
  if (!validate_free(state.free_lifetime_slots.get(), state.available_lifetime_slots,
                     state.config.lifetime_capacity, state.lifetimes,
                     state.anchor_index.get(), state.anchor_index_size) ||
      !validate_free(state.free_revision_slots.get(), state.available_revision_slots,
                     state.config.revision_capacity, state.revisions,
                     state.evidence_index.get(), state.evidence_index_size) ||
      !validate_free(state.free_resource_slots.get(), state.available_resource_slots,
                     state.config.resource_capacity, state.resources,
                     state.resource_index.get(), state.resource_index_size) ||
      !validate_free(state.free_signer_slots.get(), state.available_signer_slots,
                     state.config.signer_capacity, state.signers,
                     state.signer_index.get(), state.signer_index_size))
    return fail(Status::kIncomplete);

  std::fill_n(state.anchor_index.get(), state.anchor_index_size, 0U);
  std::fill_n(state.evidence_index.get(), state.evidence_index_size, 0U);
  std::fill_n(state.resource_index.get(), state.resource_index_size, 0U);
  std::fill_n(state.signer_index.get(), state.signer_index_size, 0U);
  std::size_t visited_revisions{};
  std::size_t reclaiming_lifetimes{};
  for (std::size_t i = 0; i < state.config.lifetime_capacity; ++i) {
    auto& life = state.lifetimes[i];
    if (!life.occupied) {
      if (life.anchor != Anchor{} || life.generation != 0 || life.exit_ns != 0 ||
          life.latest_observed_ns != 0 || life.latest_revision != 0 ||
          life.has_verified_exit || life.reclaiming || life.context_incomplete ||
          Impl::pinned(life.pins)) return fail(Status::kIncomplete);
      continue;
    }
    const bool cgroup = std::any_of(life.anchor.cgroup_id.begin(), life.anchor.cgroup_id.end(),
        [](std::uint8_t byte) { return byte != 0; });
    if (life.anchor.host_boot_id != state.config.local_boot_id || !cgroup ||
        life.anchor.birth_boottime_ns == 0 || life.anchor.host_pid == 0 ||
        life.anchor.mount_namespace_id == 0 || life.generation == 0 ||
        life.generation >= state.next_generation ||
        life.latest_observed_ns < life.anchor.birth_boottime_ns ||
        life.latest_observed_ns > state.last_boottime ||
        life.has_verified_exit != (life.exit_ns != 0) ||
        (life.has_verified_exit && (life.exit_ns < life.latest_observed_ns ||
                                    life.exit_ns > state.last_boottime)) ||
        (!life.has_verified_exit && life.reclaiming) ||
        (life.latest_revision == 0 && !life.context_incomplete) ||
        life.latest_revision > state.config.revision_capacity)
      return fail(Status::kIncomplete);
    if (life.reclaiming) {
      ++reclaiming_lifetimes;
      if (state.reclaim_lifetime_slot != i) return fail(Status::kIncomplete);
    }

    auto link = life.latest_revision;
    std::size_t chain_length{};
    std::uint32_t pin_totals[3]{};
    while (link != 0) {
      if (link > state.config.revision_capacity || ++chain_length > state.config.revision_capacity)
        return fail(Status::kIncomplete);
      const auto& revision = state.revisions[link - 1];
      if (!revision.occupied || revision.owner_slot != i ||
          (link == life.latest_revision && revision.observed_ns > life.latest_observed_ns) ||
          (revision.previous_revision != 0 &&
           (revision.previous_revision > state.config.revision_capacity ||
            !state.revisions[revision.previous_revision - 1].occupied ||
            state.revisions[revision.previous_revision - 1].generation >= revision.generation ||
            state.revisions[revision.previous_revision - 1].observed_ns > revision.observed_ns)))
        return fail(Status::kIncomplete);
      for (std::size_t pin = 0; pin < 3; ++pin) {
        if (revision.pins[pin] > std::numeric_limits<std::uint16_t>::max() - pin_totals[pin])
          return fail(Status::kIncomplete);
        pin_totals[pin] += revision.pins[pin];
      }
      ++visited_revisions;
      link = revision.previous_revision;
    }
    for (std::size_t pin = 0; pin < 3; ++pin)
      if (pin_totals[pin] != life.pins[pin]) return fail(Status::kIncomplete);
  }
  if (visited_revisions != revision_count ||
      reclaiming_lifetimes != (state.reclaim_lifetime_slot == kTombstone ? 0U : 1U))
    return fail(Status::kIncomplete);

  for (std::size_t i = 0; i < state.config.revision_capacity; ++i) {
    const auto& revision = state.revisions[i];
    if (!revision.occupied) {
      if (revision.generation != 0 || revision.observed_ns != 0 || revision.owner_slot != 0 ||
          revision.previous_revision != 0 || revision.signer_slot != 0 ||
          revision.resource_slot != 0 || revision.archive_reference_owned ||
          revision.evidence.append_log_offset != 0 || revision.evidence.archive_generation != 0 ||
          revision.evidence.length != 0 || revision.evidence.reserved != 0 ||
          revision.evidence.producer_epoch != 0 || revision.evidence.sequence != 0 ||
          std::any_of(revision.evidence.digest.begin(), revision.evidence.digest.end(),
                      [](std::uint8_t byte) { return byte != 0; }) || Impl::pinned(revision.pins))
        return fail(Status::kIncomplete);
      continue;
    }
    if (revision.generation == 0 || revision.generation >= state.next_generation ||
        revision.observed_ns == 0 || revision.observed_ns > state.last_boottime ||
        revision.owner_slot >= state.config.lifetime_capacity ||
        !state.lifetimes[revision.owner_slot].occupied ||
        revision.signer_slot >= state.config.signer_capacity ||
        !state.signers[revision.signer_slot].occupied ||
        revision.resource_slot >= state.config.resource_capacity ||
        !state.resources[revision.resource_slot].occupied || revision.evidence.length == 0 ||
        revision.evidence.archive_generation == 0 || revision.evidence.reserved != 0 ||
        revision.evidence.append_log_offset >
            std::numeric_limits<std::uint64_t>::max() - revision.evidence.length ||
        revision.evidence.producer_epoch == 0 || revision.evidence.sequence == 0)
      return fail(Status::kIncomplete);
  }
  std::fill_n(state.resource_index.get(), state.resource_index_size, 0U);
  std::fill_n(state.signer_index.get(), state.signer_index_size, 0U);
  for (std::size_t i = 0; i < state.config.revision_capacity; ++i) {
    const auto& revision = state.revisions[i];
    if (!revision.occupied) continue;
    if (state.resource_index[revision.resource_slot] == std::numeric_limits<std::uint32_t>::max() ||
        state.signer_index[revision.signer_slot] == std::numeric_limits<std::uint32_t>::max())
      return fail(Status::kIncomplete);
    ++state.resource_index[revision.resource_slot];
    ++state.signer_index[revision.signer_slot];
  }
  for (std::size_t i = 0; i < state.config.resource_capacity; ++i) {
    auto& resource = state.resources[i];
    if (!resource.occupied) {
      if (resource.length != 0 || resource.hash != 0 || resource.refs != 0 ||
          std::any_of(resource.bytes.begin(), resource.bytes.end(),
                      [](std::uint8_t byte) { return byte != 0; }))
        return fail(Status::kIncomplete);
      continue;
    }
    if (resource.length == 0 || resource.length > kMaxResourceBytes || resource.refs == 0 ||
        resource.refs != state.resource_index[i] ||
        std::any_of(resource.bytes.begin() + resource.length, resource.bytes.end(),
                    [](std::uint8_t byte) { return byte != 0; }))
      return fail(Status::kIncomplete);
    resource.hash = state.hash_resource(resource.bytes.data(), resource.length);
  }
  for (std::size_t i = 0; i < state.config.signer_capacity; ++i) {
    auto& signer = state.signers[i];
    if (!signer.occupied) {
      if (signer.hash != 0 || signer.refs != 0 ||
          std::any_of(signer.id.begin(), signer.id.end(),
                      [](std::uint8_t byte) { return byte != 0; }))
        return fail(Status::kIncomplete);
      continue;
    }
    if (signer.refs == 0 || signer.refs != state.signer_index[i] ||
        std::none_of(signer.id.begin(), signer.id.end(),
                     [](std::uint8_t byte) { return byte != 0; }))
      return fail(Status::kIncomplete);
    signer.hash = state.hash_signer(signer.id);
  }

  std::fill_n(state.anchor_index.get(), state.anchor_index_size, 0U);
  std::fill_n(state.evidence_index.get(), state.evidence_index_size, 0U);
  std::fill_n(state.resource_index.get(), state.resource_index_size, 0U);
  std::fill_n(state.signer_index.get(), state.signer_index_size, 0U);
  for (std::uint32_t i = 0; i < state.config.lifetime_capacity; ++i) {
    auto& item = state.lifetimes[i];
    if (!item.occupied) continue;
    if (state.find_anchor(item.anchor).kind != Impl::LookupKind::kNotFound)
      return fail(Status::kIncomplete);
    const auto bucket = state.insert_bucket(state.anchor_index.get(), state.anchor_index_size,
                                             state.hash_anchor(item.anchor));
    if (bucket == kTombstone) return fail(Status::kResourceLimit);
    item.anchor_index_slot = bucket;
    Impl::insert_at(state.anchor_index.get(), bucket, i);
  }
  for (std::uint32_t i = 0; i < state.config.resource_capacity; ++i) {
    auto& item = state.resources[i];
    if (!item.occupied) continue;
    if (state.find_resource(item.bytes.data(), item.length).kind != Impl::LookupKind::kNotFound)
      return fail(Status::kIncomplete);
    const auto bucket = state.insert_bucket(state.resource_index.get(), state.resource_index_size,
                                             item.hash);
    if (bucket == kTombstone) return fail(Status::kResourceLimit);
    item.index_slot = bucket;
    Impl::insert_at(state.resource_index.get(), bucket, i);
  }
  for (std::uint32_t i = 0; i < state.config.signer_capacity; ++i) {
    auto& item = state.signers[i];
    if (!item.occupied) continue;
    if (state.find_signer(item.id).kind != Impl::LookupKind::kNotFound)
      return fail(Status::kIncomplete);
    const auto bucket = state.insert_bucket(state.signer_index.get(), state.signer_index_size,
                                             item.hash);
    if (bucket == kTombstone) return fail(Status::kResourceLimit);
    item.index_slot = bucket;
    Impl::insert_at(state.signer_index.get(), bucket, i);
  }
  for (std::uint32_t i = 0; i < state.config.revision_capacity; ++i) {
    auto& item = state.revisions[i];
    if (!item.occupied) continue;
    const auto& signer = state.signers[item.signer_slot];
    if (state.find_evidence(item.evidence, signer.id).kind != Impl::LookupKind::kNotFound)
      return fail(Status::kIncomplete);
    const auto bucket = state.insert_bucket(state.evidence_index.get(), state.evidence_index_size,
        state.hash_evidence(item.evidence, signer.id));
    if (bucket == kTombstone) return fail(Status::kResourceLimit);
    item.evidence_index_slot = bucket;
    Impl::insert_at(state.evidence_index.get(), bucket, i);
  }
  return Status::kOk;
}

RetainedState::Status RetainedState::prepare_exec(
    const ExecInput& input, std::uint64_t trusted_now_boottime_ns, Reservation& out) {
  auto& state = *impl_;
  if (state.pending.active) return Status::kResourceLimit;
  if (input.anchor.host_boot_id != state.config.local_boot_id) return Status::kWrongBoot;
  if (input.observed_boottime_ns > trusted_now_boottime_ns) return Status::kFutureTimestamp;
  if (input.resource_key.size() > kMaxResourceBytes) return Status::kResourceLimit;
  if (input.resource_key.empty()) return Status::kIncomplete;
  const bool cgroup_present = std::any_of(input.anchor.cgroup_id.begin(),
      input.anchor.cgroup_id.end(), [](std::uint8_t byte) { return byte != 0; });
  const bool signer_present = std::any_of(input.signer_id.begin(), input.signer_id.end(),
      [](std::uint8_t byte) { return byte != 0; });
  if (input.anchor.host_pid == 0 || input.anchor.birth_boottime_ns == 0 ||
      input.anchor.mount_namespace_id == 0 || !cgroup_present || !signer_present ||
      input.observed_boottime_ns < input.anchor.birth_boottime_ns ||
      input.evidence.length == 0 ||
      input.evidence.archive_generation == 0 ||
      input.evidence.reserved != 0 ||
      input.evidence.append_log_offset >
          std::numeric_limits<std::uint64_t>::max() - input.evidence.length)
    return Status::kInvalidCausality;
  if (state.next_generation == 0 || state.next_generation >= std::numeric_limits<std::uint64_t>::max() - 1)
    return Status::kResourceLimit;
  if (state.next_token == 0 || state.next_token == std::numeric_limits<std::uint64_t>::max())
    return Status::kResourceLimit;
  const auto evidence_lookup = state.find_evidence(input.evidence, input.signer_id);
  if (evidence_lookup.kind == Impl::LookupKind::kFound) {
    return state.revisions[evidence_lookup.slot].evidence.digest == input.evidence.digest
        ? Status::kDuplicate : Status::kConflict;
  }
  if (evidence_lookup.kind == Impl::LookupKind::kProbeLimit) return Status::kResourceLimit;

  const auto lifetime_lookup = state.find_anchor(input.anchor);
  if (lifetime_lookup.kind == Impl::LookupKind::kProbeLimit) return Status::kResourceLimit;
  const auto lifetime = lifetime_lookup.slot;
  if (lifetime_lookup.kind == Impl::LookupKind::kFound) {
    if (state.lifetimes[lifetime].has_verified_exit) return Status::kIncomplete;
    if (input.observed_boottime_ns < state.lifetimes[lifetime].latest_observed_ns)
      return Status::kClockRollback;
  }
  const auto resource_lookup = state.find_resource(
      reinterpret_cast<const std::uint8_t*>(input.resource_key.data()), input.resource_key.size());
  const auto signer_lookup = state.find_signer(input.signer_id);
  if (resource_lookup.kind == Impl::LookupKind::kProbeLimit ||
      signer_lookup.kind == Impl::LookupKind::kProbeLimit) return Status::kResourceLimit;
  const auto resource = resource_lookup.slot;
  const auto signer = signer_lookup.slot;
  const bool new_lifetime = lifetime_lookup.kind == Impl::LookupKind::kNotFound;
  const bool new_resource = resource_lookup.kind == Impl::LookupKind::kNotFound;
  const bool new_signer = signer_lookup.kind == Impl::LookupKind::kNotFound;
  const auto lifetime_slot = new_lifetime
      ? (state.available_lifetime_slots ? state.free_lifetime_slots[state.available_lifetime_slots - 1]
                                        : kTombstone)
      : lifetime;
  const auto resource_slot = new_resource
      ? (state.available_resource_slots ? state.free_resource_slots[state.available_resource_slots - 1]
                                        : kTombstone)
      : resource;
  const auto signer_slot = new_signer
      ? (state.available_signer_slots ? state.free_signer_slots[state.available_signer_slots - 1]
                                      : kTombstone)
      : signer;
  const auto revision_slot = state.available_revision_slots
      ? state.free_revision_slots[state.available_revision_slots - 1]
      : kTombstone;
  if (lifetime_slot == kTombstone || resource_slot == kTombstone ||
      signer_slot == kTombstone || revision_slot == kTombstone)
    return Status::kResourceLimit;
  const auto anchor_bucket = new_lifetime
      ? state.insert_bucket(state.anchor_index.get(), state.anchor_index_size,
                            state.hash_anchor(input.anchor)) : kTombstone;
  const auto resource_bucket = new_resource
      ? state.insert_bucket(state.resource_index.get(), state.resource_index_size,
                            state.hash_resource(reinterpret_cast<const std::uint8_t*>(input.resource_key.data()),
                                                input.resource_key.size())) : kTombstone;
  const auto signer_bucket = new_signer
      ? state.insert_bucket(state.signer_index.get(), state.signer_index_size,
                            state.hash_signer(input.signer_id)) : kTombstone;
  const auto evidence_bucket = state.insert_bucket(state.evidence_index.get(), state.evidence_index_size,
      state.hash_evidence(input.evidence, input.signer_id));
  if ((new_lifetime && anchor_bucket == kTombstone) ||
      (new_resource && resource_bucket == kTombstone) ||
      (new_signer && signer_bucket == kTombstone) || evidence_bucket == kTombstone)
    return Status::kResourceLimit;
  auto& pending = state.pending;
  pending = {};
  pending.input = input;
  pending.exit_transaction = false;
  pending.input.resource_key = {};
  pending.resource_length = static_cast<std::uint16_t>(input.resource_key.size());
  std::copy(input.resource_key.begin(), input.resource_key.end(), pending.resource.begin());
  pending.lifetime_slot = lifetime_slot;
  pending.revision_slot = revision_slot;
  pending.resource_slot = resource_slot;
  pending.signer_slot = signer_slot;
  pending.anchor_index_slot = anchor_bucket;
  pending.evidence_index_slot = evidence_bucket;
  pending.resource_index_slot = resource_bucket;
  pending.signer_index_slot = signer_bucket;
  pending.new_lifetime = new_lifetime;
  pending.new_resource = new_resource;
  pending.new_signer = new_signer;
  pending.token = state.next_token;
  pending.active = true;
  out.token = state.next_token++;
  return Status::kOk;
}

RetainedState::Status RetainedState::commit_exec(Reservation reservation, RevisionRef& out) {
  auto& state = *impl_;
  auto& pending = state.pending;
  if (!pending.active || pending.exit_transaction || pending.lifetime_transaction || reservation.token == 0 ||
      reservation.token != pending.token)
    return Status::kInvalidReservation;
  const auto lifetime_slot = pending.lifetime_slot;
  const auto revision_slot = pending.revision_slot;
  const auto resource_slot = pending.resource_slot;
  const auto resource_hash = state.hash_resource(pending.resource.data(), pending.resource_length);

  if (pending.new_resource) {
    --state.available_resource_slots;
    auto& resource = state.resources[resource_slot];
    resource = {};
    resource.bytes = pending.resource;
    resource.length = pending.resource_length;
    resource.hash = resource_hash;
    resource.refs = 0;
    resource.index_slot = pending.resource_index_slot;
    resource.occupied = true;
    Impl::insert_at(state.resource_index.get(), resource.index_slot, resource_slot);
  }
  ++state.resources[resource_slot].refs;
  if (pending.new_signer) {
    --state.available_signer_slots;
    auto& signer = state.signers[pending.signer_slot];
    signer = {};
    signer.id = pending.input.signer_id;
    signer.hash = state.hash_signer(signer.id);
    signer.refs = 1;
    signer.index_slot = pending.signer_index_slot;
    signer.occupied = true;
    Impl::insert_at(state.signer_index.get(), signer.index_slot, pending.signer_slot);
  } else {
    ++state.signers[pending.signer_slot].refs;
  }
  if (pending.new_lifetime) {
    --state.available_lifetime_slots;
    auto& lifetime = state.lifetimes[lifetime_slot];
    lifetime = {};
    lifetime.anchor = pending.input.anchor;
    lifetime.generation = state.next_generation++;
    lifetime.latest_observed_ns = pending.input.observed_boottime_ns;
    lifetime.anchor_index_slot = pending.anchor_index_slot;
    lifetime.occupied = true;
    lifetime.context_incomplete = pending.input.context_incomplete;
    Impl::insert_at(state.anchor_index.get(), lifetime.anchor_index_slot, lifetime_slot);
    ++state.live_lifetime_count;
  }
  auto& lifetime = state.lifetimes[lifetime_slot];
  auto& revision = state.revisions[revision_slot];
  --state.available_revision_slots;
  revision = {};
  revision.evidence = pending.input.evidence;
  revision.generation = state.next_generation++;
  revision.observed_ns = pending.input.observed_boottime_ns;
  revision.owner_slot = lifetime_slot;
  revision.previous_revision = lifetime.latest_revision;
  revision.signer_slot = pending.signer_slot;
  revision.resource_slot = resource_slot;
  revision.evidence_index_slot = pending.evidence_index_slot;
  revision.archive_reference_owned = pending.input.archive_reference_owned;
  revision.occupied = true;
  lifetime.latest_revision = revision_slot + 1;
  lifetime.latest_observed_ns = pending.input.observed_boottime_ns;
  lifetime.context_incomplete = lifetime.context_incomplete || pending.input.context_incomplete;
  Impl::insert_at(state.evidence_index.get(), revision.evidence_index_slot, revision_slot);
  ++state.live_revision_count;
  state.last_boottime = std::max(state.last_boottime, revision.observed_ns);
  out = {revision_slot, 0, revision.generation};
  pending = {};
  return Status::kOk;
}

RetainedState::Status RetainedState::cancel_exec(Reservation reservation) {
  auto& state = *impl_;
  if (!state.pending.active || state.pending.exit_transaction || state.pending.lifetime_transaction || reservation.token == 0 ||
      reservation.token != state.pending.token)
    return Status::kInvalidReservation;
  state.pending = {};
  return Status::kOk;
}

RetainedState::Status RetainedState::prepare_lifetimes(
    std::span<const LifetimeObservation> observations,
    std::uint64_t trusted_now_boottime_ns, bool& context_incomplete,
    LifetimeReservation& out) {
  auto& state = *impl_;
  if (state.pending.active) return Status::kResourceLimit;
  if (observations.empty() || observations.size() > 2 || trusted_now_boottime_ns == 0)
    return Status::kInvalidCausality;
  if (trusted_now_boottime_ns < state.last_boottime) return Status::kClockRollback;
  if (state.next_token == 0 || state.next_token == std::numeric_limits<std::uint64_t>::max())
    return Status::kResourceLimit;

  std::array<std::uint32_t, 2> slots{kTombstone, kTombstone};
  std::array<std::uint32_t, 2> buckets{kTombstone, kTombstone};
  std::array<bool, 2> new_lifetimes{};
  std::size_t new_count = 0;
  context_incomplete = false;

  for (std::size_t i = 0; i < observations.size(); ++i) {
    const auto& observation = observations[i];
    const auto& anchor = observation.anchor;
    if (anchor.host_boot_id != state.config.local_boot_id) return Status::kWrongBoot;
    if (observation.observed_boottime_ns == 0 ||
        observation.observed_boottime_ns > trusted_now_boottime_ns ||
        anchor.host_pid == 0 || anchor.birth_boottime_ns == 0 ||
        anchor.mount_namespace_id == 0 ||
        observation.observed_boottime_ns < anchor.birth_boottime_ns ||
        std::none_of(anchor.cgroup_id.begin(), anchor.cgroup_id.end(),
                     [](std::uint8_t value) { return value != 0; }))
      return Status::kInvalidCausality;
    for (std::size_t prior = 0; prior < i; ++prior)
      if (observations[prior].anchor == anchor) return Status::kInvalidCausality;

    const auto lookup = state.find_anchor(anchor);
    if (lookup.kind == Impl::LookupKind::kProbeLimit) return Status::kResourceLimit;
    if (lookup.kind == Impl::LookupKind::kFound) {
      const auto& lifetime = state.lifetimes[lookup.slot];
      if (lifetime.reclaiming || lifetime.has_verified_exit) return Status::kIncomplete;
      if (observation.observed_boottime_ns < lifetime.latest_observed_ns)
        return Status::kClockRollback;
      slots[i] = lookup.slot;
      context_incomplete = context_incomplete || lifetime.context_incomplete;
    } else {
      new_lifetimes[i] = true;
      ++new_count;
      context_incomplete = true;
    }
  }

  if (new_count > state.available_lifetime_slots) return Status::kResourceLimit;
  if (state.next_generation == 0 ||
      new_count > std::numeric_limits<std::uint64_t>::max() - state.next_generation)
    return Status::kResourceLimit;

  std::size_t new_ordinal = 0;
  std::uint32_t first_bucket = kTombstone;
  for (std::size_t i = 0; i < observations.size(); ++i) {
    if (!new_lifetimes[i]) continue;
    slots[i] = state.free_lifetime_slots[state.available_lifetime_slots - 1 - new_ordinal];
    const auto hash = state.hash_anchor(observations[i].anchor);
    buckets[i] = first_bucket == kTombstone
        ? state.insert_bucket(state.anchor_index.get(), state.anchor_index_size, hash)
        : state.insert_bucket_avoiding(state.anchor_index.get(), state.anchor_index_size,
                                       hash, first_bucket);
    if (buckets[i] == kTombstone) return Status::kResourceLimit;
    if (first_bucket == kTombstone) first_bucket = buckets[i];
    ++new_ordinal;
  }

  auto& pending = state.pending;
  pending = {};
  pending.active = true;
  pending.lifetime_transaction = true;
  pending.lifetime_count = static_cast<std::uint8_t>(observations.size());
  for (std::size_t i = 0; i < observations.size(); ++i) {
    pending.lifetime_anchors[i] = observations[i].anchor;
    pending.lifetime_observed_ns[i] = observations[i].observed_boottime_ns;
    pending.lifetime_slots[i] = slots[i];
    pending.lifetime_anchor_buckets[i] = buckets[i];
    pending.new_lifetimes[i] = new_lifetimes[i];
  }
  pending.token = state.next_token++;
  out.token = pending.token;
  return Status::kOk;
}

RetainedState::Status RetainedState::commit_lifetimes(LifetimeReservation reservation) {
  auto& state = *impl_;
  auto& pending = state.pending;
  if (!pending.active || !pending.lifetime_transaction || pending.exit_transaction ||
      reservation.token == 0 || reservation.token != pending.token)
    return Status::kInvalidReservation;
  for (std::size_t i = 0; i < pending.lifetime_count; ++i) {
    const auto slot = pending.lifetime_slots[i];
    if (slot >= state.config.lifetime_capacity) return Status::kIncomplete;
    const auto& lifetime = state.lifetimes[slot];
    if (pending.new_lifetimes[i]) {
      if (lifetime.occupied || pending.lifetime_anchor_buckets[i] >= state.anchor_index_size ||
          (state.anchor_index[pending.lifetime_anchor_buckets[i]] != kEmpty &&
           state.anchor_index[pending.lifetime_anchor_buckets[i]] != kTombstone))
        return Status::kIncomplete;
    } else if (!lifetime.occupied || lifetime.anchor != pending.lifetime_anchors[i] ||
               lifetime.has_verified_exit || lifetime.reclaiming ||
               pending.lifetime_observed_ns[i] < lifetime.latest_observed_ns) {
      return Status::kIncomplete;
    }
  }
  for (std::size_t i = 0; i < pending.lifetime_count; ++i) {
    const auto slot = pending.lifetime_slots[i];
    auto& lifetime = state.lifetimes[slot];
    if (pending.new_lifetimes[i]) {
      --state.available_lifetime_slots;
      lifetime = {};
      lifetime.anchor = pending.lifetime_anchors[i];
      lifetime.generation = state.next_generation++;
      lifetime.anchor_index_slot = pending.lifetime_anchor_buckets[i];
      lifetime.occupied = true;
      lifetime.context_incomplete = true;
      Impl::insert_at(state.anchor_index.get(), lifetime.anchor_index_slot, slot);
      ++state.live_lifetime_count;
    }
    lifetime.latest_observed_ns = pending.lifetime_observed_ns[i];
    state.last_boottime = std::max(state.last_boottime, pending.lifetime_observed_ns[i]);
  }
  pending = {};
  return Status::kOk;
}

RetainedState::Status RetainedState::cancel_lifetimes(LifetimeReservation reservation) {
  auto& state = *impl_;
  if (!state.pending.active || !state.pending.lifetime_transaction ||
      state.pending.exit_transaction || reservation.token == 0 ||
      reservation.token != state.pending.token)
    return Status::kInvalidReservation;
  state.pending = {};
  return Status::kOk;
}

RetainedState::Status RetainedState::resolve(RevisionRef ref, RevisionView& out) const {
  const auto& state = *impl_;
  if (ref.slot >= state.config.revision_capacity) return Status::kStaleReference;
  const auto& revision = state.revisions[ref.slot];
  if (!revision.occupied || revision.generation != ref.generation) return Status::kStaleReference;
  const auto& lifetime = state.lifetimes[revision.owner_slot];
  if (!lifetime.occupied) return Status::kIncomplete;
  const auto& resource = state.resources[revision.resource_slot];
  if (!resource.occupied) return Status::kIncomplete;
  out.anchor = lifetime.anchor;
  out.evidence = revision.evidence;
  out.signer_id = state.signers[revision.signer_slot].id;
  out.resource_key = std::string_view(
      reinterpret_cast<const char*>(resource.bytes.data()), resource.length);
  out.observed_boottime_ns = revision.observed_ns;
  out.generation = revision.generation;
  return Status::kOk;
}

RetainedState::Status RetainedState::latest_revision(const Anchor& anchor,
    RevisionRef& out) const {
  const auto& state = *impl_;
  if (state.pending.active) return Status::kResourceLimit;
  if (anchor.host_boot_id != state.config.local_boot_id) return Status::kWrongBoot;
  const auto lookup = state.find_anchor(anchor);
  if (lookup.kind == Impl::LookupKind::kProbeLimit) return Status::kResourceLimit;
  if (lookup.kind == Impl::LookupKind::kNotFound) return Status::kNotFound;
  const auto& lifetime = state.lifetimes[lookup.slot];
  if (lifetime.reclaiming || lifetime.latest_revision == 0) return Status::kIncomplete;
  const auto slot = lifetime.latest_revision - 1;
  if (slot >= state.config.revision_capacity) return Status::kIncomplete;
  const auto& revision = state.revisions[slot];
  if (!revision.occupied || revision.owner_slot != lookup.slot) return Status::kIncomplete;
  out = {slot, 0, revision.generation};
  return Status::kOk;
}

RetainedState::Status RetainedState::lifetime_context_incomplete(
    const Anchor& anchor, bool& out) const {
  const auto& state = *impl_;
  out = false;
  if (state.pending.active) return Status::kResourceLimit;
  if (anchor.host_boot_id != state.config.local_boot_id) return Status::kWrongBoot;
  const auto lookup = state.find_anchor(anchor);
  if (lookup.kind == Impl::LookupKind::kProbeLimit) return Status::kResourceLimit;
  if (lookup.kind == Impl::LookupKind::kNotFound) return Status::kNotFound;
  const auto& lifetime = state.lifetimes[lookup.slot];
  if (!lifetime.occupied || lifetime.reclaiming) return Status::kIncomplete;
  out = lifetime.context_incomplete;
  return Status::kOk;
}

RetainedState::Status RetainedState::inspect_lifetime(
    const Anchor& anchor, LifetimeView& out) const {
  const auto& state = *impl_;
  out = {};
  if (state.pending.active) return Status::kResourceLimit;
  if (anchor.host_boot_id != state.config.local_boot_id) return Status::kWrongBoot;
  const auto lookup = state.find_anchor(anchor);
  if (lookup.kind == Impl::LookupKind::kProbeLimit) return Status::kResourceLimit;
  if (lookup.kind == Impl::LookupKind::kNotFound) return Status::kNotFound;

  const auto& lifetime = state.lifetimes[lookup.slot];
  if (!lifetime.occupied || lifetime.anchor != anchor || lifetime.generation == 0 ||
      (lifetime.has_verified_exit != (lifetime.exit_ns != 0)))
    return Status::kIncomplete;

  out.anchor = lifetime.anchor;
  out.generation = lifetime.generation;
  out.latest_observed_boottime_ns = lifetime.latest_observed_ns;
  out.verified_exit_boottime_ns = lifetime.exit_ns;
  out.has_verified_exit = lifetime.has_verified_exit;
  out.context_incomplete = lifetime.context_incomplete;
  out.reclaiming = lifetime.reclaiming;
  for (std::size_t i = 0; i < out.pin_counts.size(); ++i)
    out.pin_counts[i] = lifetime.pins[i];

  if (lifetime.reclaiming) return Status::kIncomplete;
  if (lifetime.latest_revision == 0) {
    return lifetime.context_incomplete ? Status::kOk : Status::kIncomplete;
  }

  const auto slot = lifetime.latest_revision - 1;
  if (slot >= state.config.revision_capacity) return Status::kIncomplete;
  const auto& revision = state.revisions[slot];
  if (!revision.occupied || revision.owner_slot != lookup.slot || revision.generation == 0)
    return Status::kIncomplete;
  out.latest_revision = {slot, 0, revision.generation};
  out.has_latest_revision = true;
  return Status::kOk;
}

RetainedState::Status RetainedState::prepare_exit(const Anchor& anchor,
    std::uint64_t verified_exit_boottime_ns, std::uint64_t trusted_now_boottime_ns,
    bool actual_exit_verified, ExitReservation& out) {
  auto& state = *impl_;
  if (state.pending.active) return Status::kResourceLimit;
  if (!actual_exit_verified) return Status::kIncomplete;
  if (anchor.host_boot_id != state.config.local_boot_id) return Status::kWrongBoot;
  if (trusted_now_boottime_ns == 0 || verified_exit_boottime_ns == 0)
    return Status::kInvalidCausality;
  if (verified_exit_boottime_ns > trusted_now_boottime_ns) return Status::kFutureTimestamp;
  if (state.next_token == 0 || state.next_token == std::numeric_limits<std::uint64_t>::max())
    return Status::kResourceLimit;
  const auto lookup = state.find_anchor(anchor);
  if (lookup.kind == Impl::LookupKind::kProbeLimit) return Status::kResourceLimit;
  if (lookup.kind == Impl::LookupKind::kNotFound) return Status::kNotFound;
  const auto& lifetime = state.lifetimes[lookup.slot];
  if (lifetime.reclaiming) return Status::kIncomplete;
  if (lifetime.has_verified_exit) {
    return lifetime.exit_ns == verified_exit_boottime_ns ? Status::kDuplicate
                                                         : Status::kInvalidCausality;
  }
  if (verified_exit_boottime_ns < anchor.birth_boottime_ns ||
      verified_exit_boottime_ns < lifetime.latest_observed_ns)
    return Status::kInvalidCausality;
  if (trusted_now_boottime_ns < state.last_boottime) return Status::kClockRollback;

  auto& pending = state.pending;
  pending = {};
  pending.active = true;
  pending.exit_transaction = true;
  pending.exit_anchor = anchor;
  pending.exit_ns = verified_exit_boottime_ns;
  pending.token = state.next_token++;
  out.token = pending.token;
  return Status::kOk;
}

RetainedState::Status RetainedState::commit_exit(ExitReservation reservation) {
  auto& state = *impl_;
  auto& pending = state.pending;
  if (!pending.active || !pending.exit_transaction || reservation.token == 0 ||
      reservation.token != pending.token) return Status::kInvalidReservation;
  const auto lookup = state.find_anchor(pending.exit_anchor);
  if (lookup.kind != Impl::LookupKind::kFound) {
    pending = {};
    return lookup.kind == Impl::LookupKind::kProbeLimit ? Status::kResourceLimit
                                                       : Status::kIncomplete;
  }
  auto& lifetime = state.lifetimes[lookup.slot];
  if (lifetime.reclaiming || lifetime.has_verified_exit) {
    pending = {};
    return Status::kIncomplete;
  }
  if (pending.exit_ns < lifetime.latest_observed_ns ||
      pending.exit_ns < lifetime.anchor.birth_boottime_ns) {
    pending = {};
    return Status::kInvalidCausality;
  }
  lifetime.exit_ns = pending.exit_ns;
  lifetime.has_verified_exit = true;
  state.last_boottime = std::max(state.last_boottime, pending.exit_ns);
  pending = {};
  return Status::kOk;
}

RetainedState::Status RetainedState::cancel_exit(ExitReservation reservation) {
  auto& state = *impl_;
  if (!state.pending.active || !state.pending.exit_transaction || reservation.token == 0 ||
      reservation.token != state.pending.token) return Status::kInvalidReservation;
  state.pending = {};
  return Status::kOk;
}

RetainedState::Status RetainedState::mark_exit(const Anchor& anchor,
    std::uint64_t verified_exit_boottime_ns, std::uint64_t trusted_now_boottime_ns,
    bool actual_exit_verified) {
  ExitReservation reservation{};
  const auto prepared = prepare_exit(anchor, verified_exit_boottime_ns,
      trusted_now_boottime_ns, actual_exit_verified, reservation);
  if (prepared != Status::kOk) return prepared;
  return commit_exit(reservation);
}

RetainedState::Status RetainedState::pin(RevisionRef ref, PinKind kind) {
  auto& state = *impl_;
  if (state.pending.active) return Status::kResourceLimit;
  if (static_cast<std::size_t>(kind) >= static_cast<std::size_t>(PinKind::kCount) ||
      ref.slot >= state.config.revision_capacity) return Status::kStaleReference;
  auto& revision = state.revisions[ref.slot];
  if (!revision.occupied || revision.generation != ref.generation) return Status::kStaleReference;
  if (state.lifetimes[revision.owner_slot].reclaiming) return Status::kPinned;
  auto& rp = revision.pins[static_cast<std::size_t>(kind)];
  auto& lp = state.lifetimes[revision.owner_slot].pins[static_cast<std::size_t>(kind)];
  if (rp == std::numeric_limits<std::uint16_t>::max() ||
      lp == std::numeric_limits<std::uint16_t>::max()) return Status::kResourceLimit;
  ++rp;
  ++lp;
  return Status::kOk;
}

RetainedState::Status RetainedState::release(RevisionRef ref, PinKind kind) {
  auto& state = *impl_;
  if (state.pending.active) return Status::kResourceLimit;
  if (static_cast<std::size_t>(kind) >= static_cast<std::size_t>(PinKind::kCount) ||
      ref.slot >= state.config.revision_capacity) return Status::kStaleReference;
  auto& revision = state.revisions[ref.slot];
  if (!revision.occupied || revision.generation != ref.generation) return Status::kStaleReference;
  auto& rp = revision.pins[static_cast<std::size_t>(kind)];
  auto& lp = state.lifetimes[revision.owner_slot].pins[static_cast<std::size_t>(kind)];
  if (rp == 0 || lp == 0) return Status::kIncomplete;
  --rp;
  --lp;
  return Status::kOk;
}

std::size_t RetainedState::reclaim(std::uint64_t now_boottime_ns) {
  return reclaim(now_boottime_ns, nullptr, nullptr);
}

std::size_t RetainedState::reclaim(std::uint64_t now_boottime_ns,
    EvidenceReleaseCallback release_evidence, void* context) {
  return reclaim_impl(now_boottime_ns, release_evidence, nullptr, context);
}

std::size_t RetainedState::reclaim_owned(std::uint64_t now_boottime_ns,
    OwnedEvidenceReleaseCallback release_evidence, void* context) {
  return reclaim_impl(now_boottime_ns, nullptr, release_evidence, context);
}

std::size_t RetainedState::reclaim_impl(std::uint64_t now_boottime_ns,
    EvidenceReleaseCallback release_evidence,
    OwnedEvidenceReleaseCallback release_owned_evidence, void* context) {
  auto& state = *impl_;
  if (state.pending.active) {
    state.reclaim_status = Status::kIncomplete;
    state.last_revision_work = 0;
    return 0;
  }
  if (now_boottime_ns < state.last_boottime || now_boottime_ns < state.last_reclaim_boottime) {
    state.reclaim_status = Status::kClockRollback;
    state.last_revision_work = 0;
    return 0;
  }
  state.last_reclaim_boottime = now_boottime_ns;
  state.reclaim_status = Status::kOk;
  state.last_revision_work = 0;
  std::size_t reclaimed = 0;
  const auto scan_count = std::min(state.config.reclaim_scan_budget,
                                  state.config.lifetime_capacity);
  std::size_t scanned = 0;
  while (state.last_revision_work < state.config.reclaim_revision_budget) {
    if (state.reclaim_lifetime_slot == kTombstone) {
      if (scanned >= scan_count) break;
      const auto i = static_cast<std::uint32_t>(state.reclaim_cursor);
      state.reclaim_cursor = (state.reclaim_cursor + 1) % state.config.lifetime_capacity;
      ++scanned;
      auto& candidate = state.lifetimes[i];
      if (!candidate.occupied || !candidate.has_verified_exit || Impl::pinned(candidate.pins) ||
          now_boottime_ns < candidate.exit_ns ||
          now_boottime_ns - candidate.exit_ns < kRequiredRetentionNs) continue;
      candidate.reclaiming = true;
      state.reclaim_lifetime_slot = i;
    }

    const auto i = state.reclaim_lifetime_slot;
    auto& lifetime = state.lifetimes[i];
    if (!lifetime.occupied || !lifetime.reclaiming || Impl::pinned(lifetime.pins)) {
      state.reclaim_lifetime_slot = kTombstone;
      if (lifetime.occupied) lifetime.reclaiming = false;
      continue;
    }
    if (lifetime.latest_revision != 0) {
      const auto revision_slot = lifetime.latest_revision - 1;
      auto& revision = state.revisions[revision_slot];
      if (revision.archive_reference_owned &&
          ((release_owned_evidence != nullptr &&
            !release_owned_evidence(context,
                RevisionRef{revision_slot, 0, revision.generation}, revision.evidence)) ||
           (release_owned_evidence == nullptr &&
            (release_evidence == nullptr || !release_evidence(context, revision.evidence))))) {
        lifetime.reclaiming = false;
        state.reclaim_lifetime_slot = kTombstone;
        state.reclaim_status = Status::kIncomplete;
        break;
      }
      const auto previous = revision.previous_revision;
      Impl::erase_at(state.evidence_index.get(), revision.evidence_index_slot);
      auto& signer = state.signers[revision.signer_slot];
      if (--signer.refs == 0) {
        Impl::erase_at(state.signer_index.get(), signer.index_slot);
        signer = {};
        state.free_signer_slots[state.available_signer_slots++] = revision.signer_slot;
      }
      auto& resource = state.resources[revision.resource_slot];
      if (--resource.refs == 0) {
        Impl::erase_at(state.resource_index.get(), resource.index_slot);
        resource = {};
        state.free_resource_slots[state.available_resource_slots++] = revision.resource_slot;
      }
      revision = {};
      state.free_revision_slots[state.available_revision_slots++] = revision_slot;
      --state.live_revision_count;
      lifetime.latest_revision = previous;
      ++state.last_revision_work;
      continue;
    }

    Impl::erase_at(state.anchor_index.get(), lifetime.anchor_index_slot);
    lifetime = {};
    state.free_lifetime_slots[state.available_lifetime_slots++] = i;
    --state.live_lifetime_count;
    state.reclaim_lifetime_slot = kTombstone;
    ++reclaimed;
  }
  return reclaimed;
}

RetainedState::Status RetainedState::visit_owned_revisions(
    OwnedRevisionVisitor visitor, void* context) const {
  const auto& state = *impl_;
  if (visitor == nullptr || state.pending.active) return Status::kIncomplete;
  for (std::size_t i = 0; i < state.config.revision_capacity; ++i) {
    const auto& revision = state.revisions[i];
    if (!revision.occupied) continue;
    const RevisionRef ref{static_cast<std::uint32_t>(i), 0, revision.generation};
    OwnedRevisionView view{};
    view.ref = ref;
    view.archive_reference_owned = revision.archive_reference_owned;
    view.reclaiming = state.lifetimes[revision.owner_slot].reclaiming;
    const auto resolved = resolve(ref, view.revision);
    if (resolved != Status::kOk) return Status::kIncomplete;
    if (!visitor(context, view)) return Status::kIncomplete;
  }
  return Status::kOk;
}

RetainedState::Status RetainedState::last_reclaim_status() const noexcept {
  return impl_->reclaim_status;
}

std::size_t RetainedState::last_reclaim_revision_work() const noexcept {
  return impl_->last_revision_work;
}

std::size_t RetainedState::allocated_bytes() const noexcept {
  return required_allocation_bytes(impl_->config).value_or(0);
}
std::size_t RetainedState::live_lifetimes() const noexcept { return impl_->live_lifetime_count; }
std::size_t RetainedState::live_revisions() const noexcept { return impl_->live_revision_count; }

}  // namespace kargus::assess
