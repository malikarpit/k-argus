#pragma once

#include "kargus/assess/crdt.hpp"
#include "kargus/assess/independence.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace kargus::assess {

// Receiver-private serialization of the existing local analytical maps. This
// does not own another runtime representation, authenticate history or finish
// work. The receiving coordinator must restore/reconcile every participant at
// one committed journal cut before publishing these maps.
// Export is single-writer and quiescent; callbacks must not mutate the maps.
class LocalAnalyticalCheckpoint {
 public:
  using WindowMap = std::unordered_map<std::string, std::vector<EvidenceItemView>>;
  using RegisterMap = std::unordered_map<std::string, EpistemicMultiValueRegister>;
  using Write = bool (*)(void*, std::span<const std::uint8_t>);
  using Read = bool (*)(void*, std::span<std::uint8_t>);
  enum class Status { kOk, kInvalid, kWrongBoot, kCorrupt, kResourceLimit, kAllocationFailure };
  struct Config {
    std::array<std::uint8_t, 16> boot_id{};
    std::uint64_t encoded_byte_limit{};
    std::uint32_t window_target_capacity{}, register_capacity{};
  };
  // Existing analytical window policy; independent signed history remains 60s.
  static constexpr std::size_t kWindowItemLimit = 100;

  // Structural sizing only: validates per-row syntax/bounds, not cross-row
  // uniqueness. A successful size query is not a prepared/committed snapshot;
  // write_checkpoint checks global evidence-ID uniqueness before writing bytes.
  static Status checkpoint_bytes(const Config&, const WindowMap&,
      const RegisterMap&, std::uint64_t& out) noexcept;
  // Bytes for this codec's cold sorted-reference arrays only. Nested register
  // scratch, allocator overhead and actual process RSS remain separate.
  static Status sorted_reference_bytes(const WindowMap&, const RegisterMap&,
      std::size_t& out) noexcept;
  static Status write_checkpoint(const Config&, const WindowMap&, const RegisterMap&,
      std::uint64_t snapshot_boottime_ns, Write, void*);
  // Destination maps must be empty and unpublished. On any parsing failure
  // discard the import; no partial semantic state survives a non-OK result.
  static Status restore_checkpoint(const Config&, WindowMap&, RegisterMap&,
      Read, void*, std::uint64_t exact_encoded_bytes,
      std::uint64_t validated_now_boottime_ns);
};

}  // namespace kargus::assess
