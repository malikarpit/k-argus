#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>

namespace kargus::assess {

// Private Zone 2 archive for exact, already-validated signed evidence bytes.
// The owner is single-writer; callers provide synchronization for readers.
// Recovery covers interrupted processes, not power-loss durability. `unpin`
// is a trusted coordinator operation and follows caller-validated release proof.
// References carry FIFO generations; the durable reclaimed-generation watermark
// rejects reclaimed handles before any reused offset can resolve to new bytes.
class EvidenceArchive {
 public:
  struct Config {
    std::string absolute_path;
    std::uint64_t byte_capacity;
    std::uint32_t record_capacity;
    std::uint32_t scratch_capacity;
  };

  enum class Status : std::uint8_t {
    kOk,
    kResourceLimit,
    kUnknown,
    kInvalidInput,
    kUnauthorized,
    kBusy,
    kCorrupt,
    kStaleReference,
    kNotFound,
    kBufferTooSmall,
    kIoError,
    kClockRollback,
    kPinned,
  };

  struct Reservation {
    std::uint64_t token{};
  };

  struct ArchiveRef {
    std::uint64_t absolute_offset{};  // Absolute file offset of payload bytes.
    std::uint64_t generation{};
    std::uint32_t length{};
    std::array<std::uint8_t, 32> digest{};
  };
  struct RecordView {
    ArchiveRef reference{};
    std::uint64_t observed_boottime_ns{};
    std::uint32_t pins{};
  };
  using RecordVisitor = bool (*)(void*, const RecordView&);

  explicit EvidenceArchive(const Config& config);
  ~EvidenceArchive();
  EvidenceArchive(const EvidenceArchive&) = delete;
  EvidenceArchive& operator=(const EvidenceArchive&) = delete;

  Status status() const noexcept;
  Status recovery_status() const noexcept;
  // Pins found while reopening need their external ownership table restored.
  // This count never releases a pin or establishes a recovery completion claim.
  std::uint32_t recovered_pinned_records() const noexcept;
  Status prepare(std::span<const std::uint8_t> signed_bytes,
                 std::uint64_t observed_boottime_ns, Reservation& out);
  // Returns the exact reserved reference metadata for transaction planning.
  // A preview is never committed evidence and cannot be read or admitted.
  Status describe_pending(Reservation reservation, ArchiveRef& out) const;
  Status commit(Reservation reservation, ArchiveRef& out);
  // Checked file + directory persistence barrier for custody coordinators.
  // Requires a complete committed state; physical power-loss qualification
  // remains a separate storage/testbed obligation.
  Status sync_committed();
  Status cancel(Reservation reservation);
  Status read_into(const ArchiveRef& ref, std::span<std::uint8_t> output,
                   std::size_t& bytes_read);
  Status pin(const ArchiveRef& ref);
  Status unpin(const ArchiveRef& ref);
  Status inspect(const ArchiveRef& ref, RecordView& out) const;
  // Read-only complete inventory for owner reconciliation. Incomplete/pending
  // storage or a stopped/throwing callback never yields a successful scan.
  // Callback mutation and nested scans are refused; this is not authentication.
  Status visit_committed(RecordVisitor visitor, void* context) const;
  // The caller validates the floor; this component enforces monotonic BOOTTIME
  // and floor <= now-60s. Only FIFO, committed, unpinned records at or below
  // the floor can be reclaimed. Pending state blocks reuse as UNKNOWN.
  Status reclaim(std::uint64_t now_boottime_ns,
                 std::uint64_t validated_retention_floor_boottime_ns);

  std::uint64_t byte_capacity() const noexcept;
  std::uint64_t bytes_used() const noexcept;
  std::uint32_t live_records() const noexcept;
  std::size_t allocated_scratch_bytes() const noexcept;
  std::size_t allocated_metadata_bytes() const noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace kargus::assess
