#include "kargus/assess/evidence_archive.hpp"

#include "blake3.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <new>
#include <string_view>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

namespace kargus::assess {
namespace {

constexpr std::array<std::uint8_t, 8> kSuperMagic{'K', 'A', 'R', 'G', 'E', 'V', '0', '1'};
constexpr std::array<std::uint8_t, 4> kFrameMagic{'K', 'A', 'E', 'V'};
constexpr std::uint16_t kVersion = 1;
constexpr std::size_t kSuperBytes = 160;
constexpr std::size_t kFrameBytes = 104;
constexpr std::uint64_t kDataStart = 2 * kSuperBytes;
constexpr std::uint64_t kMinCapacity = kDataStart + 2 * kFrameBytes;
constexpr std::uint64_t kRetentionNs = 60'000'000'000ULL;
constexpr std::uint16_t kPending = 1;
constexpr std::uint16_t kCommitted = 2;
constexpr std::uint16_t kCancelled = 3;
constexpr std::uint16_t kWrap = 4;

void put16(std::uint8_t* out, std::uint16_t value) {
  out[0] = static_cast<std::uint8_t>(value);
  out[1] = static_cast<std::uint8_t>(value >> 8);
}
void put32(std::uint8_t* out, std::uint32_t value) {
  for (std::size_t i = 0; i < 4; ++i) out[i] = static_cast<std::uint8_t>(value >> (8 * i));
}
void put64(std::uint8_t* out, std::uint64_t value) {
  for (std::size_t i = 0; i < 8; ++i) out[i] = static_cast<std::uint8_t>(value >> (8 * i));
}
std::uint16_t get16(const std::uint8_t* in) {
  return static_cast<std::uint16_t>(in[0]) |
         static_cast<std::uint16_t>(static_cast<std::uint16_t>(in[1]) << 8);
}
std::uint32_t get32(const std::uint8_t* in) {
  std::uint32_t value = 0;
  for (std::size_t i = 0; i < 4; ++i) value |= static_cast<std::uint32_t>(in[i]) << (8 * i);
  return value;
}
std::uint64_t get64(const std::uint8_t* in) {
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < 8; ++i) value |= static_cast<std::uint64_t>(in[i]) << (8 * i);
  return value;
}

std::array<std::uint8_t, 32> blake3(std::span<const std::uint8_t> bytes) {
  std::array<std::uint8_t, 32> digest{};
  blake3_hasher hasher;
  blake3_hasher_init(&hasher);
  blake3_hasher_update(&hasher, bytes.data(), bytes.size());
  blake3_hasher_finalize(&hasher, digest.data(), digest.size());
  return digest;
}

bool write_full(int fd, const std::uint8_t* bytes, std::size_t length,
                std::uint64_t offset) {
  std::size_t written = 0;
  while (written < length) {
    const auto result = ::pwrite(fd, bytes + written, length - written,
                                 static_cast<off_t>(offset + written));
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    written += static_cast<std::size_t>(result);
  }
  return true;
}

bool read_full(int fd, std::uint8_t* bytes, std::size_t length,
               std::uint64_t offset) {
  std::size_t read = 0;
  while (read < length) {
    const auto result = ::pread(fd, bytes + read, length - read,
                                static_cast<off_t>(offset + read));
    if (result < 0 && errno == EINTR) continue;
    if (result <= 0) return false;
    read += static_cast<std::size_t>(result);
  }
  return true;
}

bool open_parent_no_follow(const std::string& path, int& parent_fd, std::string& leaf) {
  if (path.size() < 2 || path.front() != '/' || path.back() == '/') return false;
  int current = ::open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (current < 0) return false;
  std::size_t start = 1;
  while (start < path.size()) {
    const auto slash = path.find('/', start);
    const auto end = slash == std::string::npos ? path.size() : slash;
    if (end == start) {
      ++start;
      continue;
    }
    const std::string component(path.data() + start, end - start);
    if (component == "." || component == "..") {
      ::close(current);
      return false;
    }
    if (slash == std::string::npos) {
      leaf = component;
      parent_fd = current;
      return true;
    }
    const auto next = ::openat(current, component.c_str(),
                               O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (next < 0) {
      ::close(current);
      return false;
    }
    ::close(current);
    current = next;
    start = slash + 1;
  }
  ::close(current);
  return false;
}

}  // namespace

struct EvidenceArchive::Impl {
  struct Super {
    std::uint64_t sequence{};
    std::uint64_t capacity{};
    std::uint64_t ring_bytes{};
    std::uint32_t record_capacity{};
    std::uint32_t count{};
    std::uint64_t head{};
    std::uint64_t tail{};
    std::uint64_t used{};
    std::uint64_t next_generation{1};
    std::uint64_t last_now{};
    std::uint64_t last_floor{};
    std::uint64_t pending_generation{};
    std::uint64_t pending_frame{};
    std::uint64_t reclaimed_generation{};
    bool has_pending{};
  };
  struct Frame {
    std::uint16_t state{};
    std::uint64_t total{};
    std::uint64_t generation{};
    std::uint32_t length{};
    std::uint32_t pins{};
    std::uint64_t observed_ns{};
    std::array<std::uint8_t, 32> digest{};
  };
  Config config;
  std::unique_ptr<std::uint8_t[]> scratch;
  int fd{-1};
  int parent_fd{-1};
  Status open_status{Status::kInvalidInput};
  Status recovery{Status::kOk};
  std::uint32_t recovered_pinned_records{};
  bool poisoned{};
  mutable bool inspecting{};
  bool pending_active{};
  std::uint64_t pending_token{};
  Super super{};
  Super pending_before{};

  explicit Impl(const Config& cfg) : config(cfg) {
    if (config.absolute_path.empty() || config.byte_capacity < kMinCapacity ||
        (config.byte_capacity & 7U) != 0 ||
        config.record_capacity == 0 || config.scratch_capacity == 0 ||
        config.scratch_capacity > 65'536 ||
        config.byte_capacity > static_cast<std::uint64_t>(std::numeric_limits<off_t>::max())) {
      open_status = Status::kInvalidInput;
      return;
    }
    scratch.reset(new (std::nothrow) std::uint8_t[config.scratch_capacity]);
    if (!scratch) {
      open_status = Status::kResourceLimit;
      return;
    }
    open_status = open_and_recover();
  }

  ~Impl() {
    if (fd >= 0) ::close(fd);
    if (parent_fd >= 0) ::close(parent_fd);
  }

  std::array<std::uint8_t, kSuperBytes> encode_super(const Super& value) const {
    std::array<std::uint8_t, kSuperBytes> bytes{};
    std::copy(kSuperMagic.begin(), kSuperMagic.end(), bytes.begin());
    put64(bytes.data() + 8, value.sequence);
    put64(bytes.data() + 16, value.capacity);
    put64(bytes.data() + 24, value.ring_bytes);
    put32(bytes.data() + 32, value.record_capacity);
    put32(bytes.data() + 36, value.count);
    put64(bytes.data() + 40, value.head);
    put64(bytes.data() + 48, value.tail);
    put64(bytes.data() + 56, value.used);
    put64(bytes.data() + 64, value.next_generation);
    put64(bytes.data() + 72, value.last_now);
    put64(bytes.data() + 80, value.last_floor);
    put64(bytes.data() + 88, value.pending_generation);
    put64(bytes.data() + 96, value.pending_frame);
    put64(bytes.data() + 104, value.has_pending ? 1 : 0);
    put64(bytes.data() + 112, value.reclaimed_generation);
    const auto digest = blake3(std::span<const std::uint8_t>(bytes.data(), 120));
    std::copy(digest.begin(), digest.end(), bytes.begin() + 120);
    return bytes;
  }

  bool decode_super(const std::array<std::uint8_t, kSuperBytes>& bytes, Super& value) const {
    if (!std::equal(kSuperMagic.begin(), kSuperMagic.end(), bytes.begin())) return false;
    const auto digest = blake3(std::span<const std::uint8_t>(bytes.data(), 120));
    if (!std::equal(digest.begin(), digest.end(), bytes.begin() + 120)) return false;
    value.sequence = get64(bytes.data() + 8);
    value.capacity = get64(bytes.data() + 16);
    value.ring_bytes = get64(bytes.data() + 24);
    value.record_capacity = get32(bytes.data() + 32);
    value.count = get32(bytes.data() + 36);
    value.head = get64(bytes.data() + 40);
    value.tail = get64(bytes.data() + 48);
    value.used = get64(bytes.data() + 56);
    value.next_generation = get64(bytes.data() + 64);
    value.last_now = get64(bytes.data() + 72);
    value.last_floor = get64(bytes.data() + 80);
    value.pending_generation = get64(bytes.data() + 88);
    value.pending_frame = get64(bytes.data() + 96);
    value.reclaimed_generation = get64(bytes.data() + 112);
    value.has_pending = get64(bytes.data() + 104) == 1;
    return get64(bytes.data() + 104) <= 1 && value.sequence != 0 &&
           value.capacity == config.byte_capacity && value.ring_bytes == config.byte_capacity - kDataStart &&
           value.record_capacity == config.record_capacity && value.count <= value.record_capacity &&
           value.head < value.ring_bytes && value.tail < value.ring_bytes &&
           value.used <= value.ring_bytes && value.next_generation != 0 &&
           value.reclaimed_generation < value.next_generation &&
           ((value.head + value.used) % value.ring_bytes) == value.tail &&
           (value.has_pending ? (value.count != 0 && value.pending_generation != 0 &&
                                 value.pending_generation > value.reclaimed_generation &&
                                 value.pending_generation < value.next_generation &&
                                 value.pending_frame < value.ring_bytes)
                              : (value.pending_generation == 0 && value.pending_frame == 0));
  }

  std::array<std::uint8_t, kFrameBytes> encode_frame(const Frame& frame) const {
    std::array<std::uint8_t, kFrameBytes> bytes{};
    std::copy(kFrameMagic.begin(), kFrameMagic.end(), bytes.begin());
    put16(bytes.data() + 4, kVersion);
    put16(bytes.data() + 6, frame.state);
    put64(bytes.data() + 8, frame.total);
    put64(bytes.data() + 16, frame.generation);
    put32(bytes.data() + 24, frame.length);
    put32(bytes.data() + 28, frame.pins);
    put64(bytes.data() + 32, frame.observed_ns);
    std::copy(frame.digest.begin(), frame.digest.end(), bytes.begin() + 40);
    const auto checksum = blake3(std::span<const std::uint8_t>(bytes.data(), 72));
    std::copy(checksum.begin(), checksum.end(), bytes.begin() + 72);
    return bytes;
  }

  bool decode_frame(const std::array<std::uint8_t, kFrameBytes>& bytes, Frame& frame) const {
    if (!std::equal(kFrameMagic.begin(), kFrameMagic.end(), bytes.begin()) ||
        get16(bytes.data() + 4) != kVersion) return false;
    const auto checksum = blake3(std::span<const std::uint8_t>(bytes.data(), 72));
    if (!std::equal(checksum.begin(), checksum.end(), bytes.begin() + 72)) return false;
    frame.state = get16(bytes.data() + 6);
    frame.total = get64(bytes.data() + 8);
    frame.generation = get64(bytes.data() + 16);
    frame.length = get32(bytes.data() + 24);
    frame.pins = get32(bytes.data() + 28);
    frame.observed_ns = get64(bytes.data() + 32);
    std::copy_n(bytes.begin() + 40, 32, frame.digest.begin());
    if (frame.total < kFrameBytes || (frame.total & 7) != 0) return false;
    if (frame.state == kWrap) return frame.length == 0 && frame.generation == 0;
    if (frame.state != kPending && frame.state != kCommitted && frame.state != kCancelled)
      return false;
    return frame.length > 0 && frame.total >= kFrameBytes + frame.length && frame.generation != 0;
  }

  bool persist(Super next) {
    if (super.sequence == std::numeric_limits<std::uint64_t>::max()) return false;
    next.sequence = super.sequence + 1;
    const auto bytes = encode_super(next);
    const auto slot = (next.sequence & 1U) ? kSuperBytes : 0;
    if (!write_full(fd, bytes.data(), bytes.size(), slot)) return false;
    super = next;
    return true;
  }

  bool read_frame(std::uint64_t ring_offset, Frame& frame) const {
    if (ring_offset >= super.ring_bytes || super.ring_bytes - ring_offset < kFrameBytes)
      return false;
    std::array<std::uint8_t, kFrameBytes> bytes{};
    if (!read_full(fd, bytes.data(), bytes.size(), kDataStart + ring_offset)) return false;
    return decode_frame(bytes, frame);
  }

  bool write_frame(std::uint64_t ring_offset, const Frame& frame) {
    const auto bytes = encode_frame(frame);
    return write_full(fd, bytes.data(), bytes.size(), kDataStart + ring_offset);
  }

  Status open_and_recover() {
    std::string leaf;
    if (!open_parent_no_follow(config.absolute_path, parent_fd, leaf)) return Status::kUnauthorized;
    fd = ::openat(parent_fd, leaf.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW |
                  O_CLOEXEC | O_NONBLOCK, 0600);
    bool created = fd >= 0;
    if (fd < 0 && errno == EEXIST)
      fd = ::openat(parent_fd, leaf.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return errno == ELOOP || errno == EACCES ? Status::kUnauthorized
                                                         : Status::kIoError;
    if (created && ::fchmod(fd, 0600) != 0) return Status::kIoError;
    struct stat metadata{};
    if (::fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != ::geteuid() || (metadata.st_mode & 07777) != 0600 ||
        metadata.st_nlink != 1) return Status::kUnauthorized;
    if (::flock(fd, LOCK_EX | LOCK_NB) != 0)
      return errno == EWOULDBLOCK || errno == EAGAIN ? Status::kBusy : Status::kIoError;

    if (created) {
      super.capacity = config.byte_capacity;
      super.ring_bytes = config.byte_capacity - kDataStart;
      super.record_capacity = config.record_capacity;
      super.next_generation = 1;
      if (!persist(super) || !persist(super)) return Status::kIoError;
      return Status::kOk;
    }
    if (metadata.st_size < static_cast<off_t>(kDataStart) ||
        metadata.st_size > static_cast<off_t>(config.byte_capacity)) return Status::kCorrupt;
    std::array<std::uint8_t, kSuperBytes> first_bytes{};
    std::array<std::uint8_t, kSuperBytes> second_bytes{};
    Super first{};
    Super second{};
    const bool first_ok = read_full(fd, first_bytes.data(), first_bytes.size(), 0) &&
                          decode_super(first_bytes, first);
    const bool second_ok = read_full(fd, second_bytes.data(), second_bytes.size(), kSuperBytes) &&
                           decode_super(second_bytes, second);
    if (!first_ok || !second_ok) return Status::kCorrupt;
    if (first.sequence == second.sequence ||
        (first.sequence > second.sequence ? first.sequence - second.sequence
                                           : second.sequence - first.sequence) != 1)
      return Status::kCorrupt;
    super = first.sequence > second.sequence ? first : second;
    const auto scan = scan_ring();
    if (scan != Status::kOk) return scan;
    if (super.has_pending) recovery = Status::kUnknown;
    return Status::kOk;
  }

  Status scan_ring() {
    auto offset = super.head;
    auto remaining = super.used;
    std::uint32_t count = 0;
    auto previous_generation = super.reclaimed_generation;
    bool saw_pending = false;
    bool pending_match = false;
    while (remaining != 0) {
      const auto to_end = super.ring_bytes - offset;
      if (to_end < kFrameBytes) {
        if (remaining < to_end) return Status::kCorrupt;
        remaining -= to_end;
        offset = 0;
        continue;
      }
      Frame frame{};
      if (!read_frame(offset, frame) || frame.total > to_end || frame.total > remaining)
        return Status::kCorrupt;
      if (frame.state == kWrap) {
        if (frame.total != to_end || frame.length != 0) return Status::kCorrupt;
      } else {
        ++count;
        if (count > super.record_capacity) return Status::kCorrupt;
        const auto is_pending = frame.state == kPending;
        if (is_pending) saw_pending = true;
        const auto is_cancelled_pending = frame.state == kCancelled && super.has_pending &&
            frame.generation == super.pending_generation && offset == super.pending_frame;
        if (frame.state == kCancelled && !is_cancelled_pending) return Status::kCorrupt;
        if (frame.generation <= previous_generation || frame.generation >= super.next_generation)
          return Status::kCorrupt;
        previous_generation = frame.generation;
        if (super.has_pending && frame.generation == super.pending_generation &&
            offset == super.pending_frame &&
            (is_pending || frame.state == kCommitted || is_cancelled_pending))
          pending_match = true;
        if (frame.state == kCommitted || is_pending) {
          if (frame.length > config.scratch_capacity ||
              !read_full(fd, scratch.get(), frame.length, kDataStart + offset + kFrameBytes))
            return Status::kCorrupt;
          const auto digest = blake3(std::span<const std::uint8_t>(scratch.get(), frame.length));
          if (digest != frame.digest) return Status::kCorrupt;
          if (frame.pins != 0) ++recovered_pinned_records;
        }
      }
      remaining -= frame.total;
      offset += frame.total;
      if (offset == super.ring_bytes) offset = 0;
    }
    if (count != super.count || offset != super.tail || previous_generation >= super.next_generation)
      return Status::kCorrupt;
    if (saw_pending && !super.has_pending) return Status::kCorrupt;
    if (super.has_pending && !pending_match) return Status::kUnknown;
    return Status::kOk;
  }

  Status validate_ref(const ArchiveRef& ref, Frame& frame, std::uint64_t& ring_offset) const {
    if (ref.generation <= super.reclaimed_generation || ref.generation >= super.next_generation)
      return Status::kStaleReference;
    if (ref.absolute_offset < kDataStart + kFrameBytes ||
        ref.absolute_offset >= config.byte_capacity) return Status::kStaleReference;
    ring_offset = ref.absolute_offset - kDataStart - kFrameBytes;
    if (!read_frame(ring_offset, frame)) return Status::kCorrupt;
    if (frame.generation != ref.generation) return Status::kStaleReference;
    if (frame.state == kPending) return Status::kUnknown;
    if (frame.state != kCommitted) return Status::kStaleReference;
    if (frame.length != ref.length || frame.digest != ref.digest) return Status::kStaleReference;
    return Status::kOk;
  }

  Status write_updated_frame(std::uint64_t offset, Frame& frame) {
    if (!write_frame(offset, frame)) {
      poisoned = true;
      recovery = Status::kUnknown;
      return Status::kUnknown;
    }
    if (!persist(super)) {
      poisoned = true;
      recovery = Status::kUnknown;
      return Status::kUnknown;
    }
    return Status::kOk;
  }
};

EvidenceArchive::EvidenceArchive(const Config& config) : impl_(std::make_unique<Impl>(config)) {}
EvidenceArchive::~EvidenceArchive() = default;

EvidenceArchive::Status EvidenceArchive::status() const noexcept { return impl_->open_status; }
EvidenceArchive::Status EvidenceArchive::recovery_status() const noexcept { return impl_->recovery; }
EvidenceArchive::Status EvidenceArchive::sync_committed() {
  auto& state=*impl_;
  if(state.open_status!=Status::kOk) return state.open_status;
  if(state.inspecting) return Status::kBusy;
  if(state.poisoned||state.recovery==Status::kUnknown||state.pending_active||state.super.has_pending)
    return Status::kUnknown;
  auto sync=[](int fd) {int result;do{result=::fsync(fd);}while(result<0&&errno==EINTR);return result==0;};
  if(!sync(state.fd)||!sync(state.parent_fd)) {
    state.poisoned=true;state.recovery=Status::kUnknown;return Status::kIoError;
  }
  return Status::kOk;
}
std::uint32_t EvidenceArchive::recovered_pinned_records() const noexcept {
  return impl_->recovered_pinned_records;
}

EvidenceArchive::Status EvidenceArchive::prepare(std::span<const std::uint8_t> signed_bytes,
    std::uint64_t observed_boottime_ns, Reservation& out) {
  auto& state = *impl_;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.inspecting) return Status::kBusy;
  if (state.poisoned || state.recovery == Status::kUnknown) return Status::kUnknown;
  if (state.pending_active || state.super.has_pending) return Status::kUnknown;
  if (signed_bytes.empty() || signed_bytes.size() > state.config.scratch_capacity ||
      signed_bytes.size() > std::numeric_limits<std::uint32_t>::max() ||
      observed_boottime_ns == 0) return Status::kInvalidInput;
  if (observed_boottime_ns < state.super.last_now) return Status::kClockRollback;
  if (state.super.next_generation == std::numeric_limits<std::uint64_t>::max())
    return Status::kResourceLimit;
  const auto total = (kFrameBytes + signed_bytes.size() + 7) & ~std::uint64_t{7};
  if (total > state.super.ring_bytes || state.super.count >= state.super.record_capacity)
    return Status::kResourceLimit;

  auto before = state.super;
  if (before.used == 0) {
    before.head = 0;
    before.tail = 0;
  }
  const auto tail_remainder = before.ring_bytes - before.tail;
  const auto wrap_bytes = before.tail + total > before.ring_bytes ? tail_remainder : 0;
  const auto needed = wrap_bytes + total;
  if (needed > before.ring_bytes - before.used) return Status::kResourceLimit;
  if (wrap_bytes >= kFrameBytes) {
    Impl::Frame marker{};
    marker.state = kWrap;
    marker.total = wrap_bytes;
    const auto marker_bytes = state.encode_frame(marker);
    if (!write_full(state.fd, marker_bytes.data(), marker_bytes.size(), kDataStart + before.tail)) {
      state.poisoned = true;
      state.recovery = Status::kUnknown;
      return Status::kUnknown;
    }
  }
  const auto frame_offset = wrap_bytes ? 0 : before.tail;
  const auto generation = before.next_generation;
  Impl::Frame frame{};
  frame.state = kPending;
  frame.total = total;
  frame.generation = generation;
  frame.length = static_cast<std::uint32_t>(signed_bytes.size());
  frame.observed_ns = observed_boottime_ns;
  frame.digest = blake3(signed_bytes);
  const auto encoded = state.encode_frame(frame);
  const auto absolute_frame = kDataStart + frame_offset;
  if (!write_full(state.fd, encoded.data(), encoded.size(), absolute_frame) ||
      !write_full(state.fd, signed_bytes.data(), signed_bytes.size(), absolute_frame + kFrameBytes)) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  const auto padding = total - kFrameBytes - signed_bytes.size();
  if (padding != 0) {
    std::array<std::uint8_t, 8> zeros{};
    if (!write_full(state.fd, zeros.data(), padding, absolute_frame + kFrameBytes + signed_bytes.size())) {
      state.poisoned = true;
      state.recovery = Status::kUnknown;
      return Status::kUnknown;
    }
  }
  auto next = before;
  next.used += needed;
  next.tail = frame_offset + total;
  if (next.tail == next.ring_bytes) next.tail = 0;
  ++next.count;
  next.next_generation = generation + 1;
  next.has_pending = true;
  next.pending_generation = generation;
  next.pending_frame = frame_offset;
  if (!state.persist(next)) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  state.pending_active = true;
  state.pending_token = generation;
  state.pending_before = state.super;
  state.pending_before.head = before.head;
  state.pending_before.tail = before.tail;
  state.pending_before.used = before.used;
  state.pending_before.count = before.count;
  // Preserve the old persisted generation watermark only for tail rollback;
  // generations are intentionally never reused after a successful prepare.
  state.pending_before.next_generation = before.next_generation;
  out.token = generation;
  return Status::kOk;
}

EvidenceArchive::Status EvidenceArchive::describe_pending(Reservation reservation,
    ArchiveRef& out) const {
  const auto& state = *impl_;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.poisoned || state.recovery == Status::kUnknown) return Status::kUnknown;
  if (!state.pending_active || !state.super.has_pending || reservation.token == 0 ||
      reservation.token != state.pending_token ||
      reservation.token != state.super.pending_generation) return Status::kInvalidInput;
  Impl::Frame frame{};
  if (!state.read_frame(state.super.pending_frame, frame) || frame.state != kPending ||
      frame.generation != reservation.token) return Status::kUnknown;
  ArchiveRef preview{};
  preview.absolute_offset = kDataStart + state.super.pending_frame + kFrameBytes;
  preview.generation = frame.generation;
  preview.length = frame.length;
  preview.digest = frame.digest;
  out = preview;
  return Status::kOk;
}

EvidenceArchive::Status EvidenceArchive::commit(Reservation reservation, ArchiveRef& out) {
  auto& state = *impl_;
  if (state.inspecting) return Status::kBusy;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.poisoned || state.recovery == Status::kUnknown) return Status::kUnknown;
  if (!state.pending_active || reservation.token == 0 || reservation.token != state.pending_token)
    return Status::kInvalidInput;
  Impl::Frame frame{};
  if (!state.read_frame(state.super.pending_frame, frame) || frame.state != kPending ||
      frame.generation != reservation.token) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  frame.state = kCommitted;
  if (!state.write_frame(state.super.pending_frame, frame)) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  auto next = state.super;
  next.has_pending = false;
  next.pending_generation = 0;
  next.pending_frame = 0;
  next.last_now = std::max(next.last_now, frame.observed_ns);
  const auto frame_offset = state.super.pending_frame;
  if (!state.persist(next)) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  const auto absolute_offset = kDataStart + frame_offset + kFrameBytes;
  state.pending_active = false;
  state.pending_token = 0;
  state.recovery = Status::kOk;
  out.absolute_offset = absolute_offset;
  out.generation = frame.generation;
  out.length = frame.length;
  out.digest = frame.digest;
  return Status::kOk;
}

EvidenceArchive::Status EvidenceArchive::cancel(Reservation reservation) {
  auto& state = *impl_;
  if (state.inspecting) return Status::kBusy;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.poisoned || state.recovery == Status::kUnknown) return Status::kUnknown;
  if (!state.pending_active || reservation.token == 0 || reservation.token != state.pending_token)
    return Status::kInvalidInput;
  Impl::Frame cancelled{};
  if (!state.read_frame(state.super.pending_frame, cancelled) || cancelled.state != kPending ||
      cancelled.generation != reservation.token) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  cancelled.state = kCancelled;
  if (!state.write_frame(state.super.pending_frame, cancelled)) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  auto next = state.super;
  next.head = state.pending_before.head;
  next.tail = state.pending_before.tail;
  next.used = state.pending_before.used;
  next.count = state.pending_before.count;
  next.has_pending = false;
  next.pending_generation = 0;
  next.pending_frame = 0;
  // Retain the generation advance so a cancelled reservation is never reused.
  if (!state.persist(next)) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  state.pending_active = false;
  state.pending_token = 0;
  return Status::kOk;
}

EvidenceArchive::Status EvidenceArchive::read_into(const ArchiveRef& ref,
    std::span<std::uint8_t> output, std::size_t& bytes_read) {
  auto& state = *impl_;
  bytes_read = 0;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.poisoned) return Status::kUnknown;
  Impl::Frame frame{};
  std::uint64_t ring_offset{};
  const auto valid = state.validate_ref(ref, frame, ring_offset);
  if (valid != Status::kOk) return valid;
  if (output.size() < frame.length) return Status::kBufferTooSmall;
  if (!read_full(state.fd, state.scratch.get(), frame.length,
                 kDataStart + ring_offset + kFrameBytes)) return Status::kIoError;
  const auto digest = blake3(std::span<const std::uint8_t>(state.scratch.get(), frame.length));
  if (digest != frame.digest) {
    state.poisoned = true;
    state.recovery = Status::kCorrupt;
    return Status::kCorrupt;
  }
  std::copy_n(state.scratch.get(), frame.length, output.begin());
  bytes_read = frame.length;
  return Status::kOk;
}

EvidenceArchive::Status EvidenceArchive::pin(const ArchiveRef& ref) {
  auto& state = *impl_;
  if (state.inspecting) return Status::kBusy;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.poisoned) return Status::kUnknown;
  Impl::Frame frame{};
  std::uint64_t ring_offset{};
  const auto valid = state.validate_ref(ref, frame, ring_offset);
  if (valid != Status::kOk) return valid;
  if (frame.pins == std::numeric_limits<std::uint32_t>::max()) return Status::kResourceLimit;
  ++frame.pins;
  return state.write_updated_frame(ring_offset, frame);
}

EvidenceArchive::Status EvidenceArchive::unpin(const ArchiveRef& ref) {
  auto& state = *impl_;
  if (state.inspecting) return Status::kBusy;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.poisoned) return Status::kUnknown;
  Impl::Frame frame{};
  std::uint64_t ring_offset{};
  const auto valid = state.validate_ref(ref, frame, ring_offset);
  if (valid != Status::kOk) return valid;
  if (frame.pins == 0) return Status::kInvalidInput;
  --frame.pins;
  return state.write_updated_frame(ring_offset, frame);
}

EvidenceArchive::Status EvidenceArchive::inspect(const ArchiveRef& ref, RecordView& out) const {
  out = {};
  const auto& state = *impl_;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.poisoned) return Status::kUnknown;
  Impl::Frame frame{};
  std::uint64_t offset{};
  const auto status = state.validate_ref(ref, frame, offset);
  if (status != Status::kOk) return status;
  out = {ref, frame.observed_ns, frame.pins};
  return Status::kOk;
}

EvidenceArchive::Status EvidenceArchive::visit_committed(RecordVisitor visitor, void* context) const {
  const auto& state = *impl_;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.inspecting) return Status::kBusy;
  if (state.poisoned || state.recovery != Status::kOk || state.super.has_pending)
    return Status::kUnknown;
  if (!visitor) return Status::kInvalidInput;
  struct InspectionScope {
    bool& flag;
    explicit InspectionScope(bool& value) : flag(value) { flag = true; }
    ~InspectionScope() { flag = false; }
  } scope(state.inspecting);
  auto offset = state.super.head;
  auto remaining = state.super.used;
  auto generation = state.super.reclaimed_generation;
  std::uint32_t count{};
  while (remaining != 0) {
    const auto to_end = state.super.ring_bytes - offset;
    if (to_end < kFrameBytes) {
      if (remaining < to_end) return Status::kCorrupt;
      remaining -= to_end; offset = 0; continue;
    }
    Impl::Frame frame{};
    if (!state.read_frame(offset, frame) || frame.total > to_end || frame.total > remaining)
      return Status::kCorrupt;
    if (frame.state == kWrap) {
      if (frame.total != to_end || frame.length != 0) return Status::kCorrupt;
    } else {
      if (frame.state != kCommitted || frame.generation <= generation ||
          frame.generation >= state.super.next_generation || count == state.super.count ||
          frame.length > state.config.scratch_capacity ||
          !read_full(state.fd, state.scratch.get(), frame.length, kDataStart + offset + kFrameBytes))
        return frame.state == kPending ? Status::kUnknown : Status::kCorrupt;
      const auto digest = blake3(std::span<const std::uint8_t>(state.scratch.get(), frame.length));
      if (digest != frame.digest) return Status::kCorrupt;
      RecordView record{{kDataStart + offset + kFrameBytes, frame.generation,
                         frame.length, frame.digest}, frame.observed_ns, frame.pins};
      try {
        if (!visitor(context, record)) return Status::kUnknown;
      } catch (...) { return Status::kUnknown; }
      generation = frame.generation; ++count;
    }
    remaining -= frame.total; offset += frame.total;
    if (offset == state.super.ring_bytes) offset = 0;
  }
  return count == state.super.count && offset == state.super.tail ? Status::kOk : Status::kCorrupt;
}

EvidenceArchive::Status EvidenceArchive::reclaim(std::uint64_t now_boottime_ns,
    std::uint64_t validated_retention_floor_boottime_ns) {
  auto& state = *impl_;
  if (state.inspecting) return Status::kBusy;
  if (state.open_status != Status::kOk) return state.open_status;
  if (state.poisoned || state.recovery == Status::kUnknown || state.super.has_pending)
    return Status::kUnknown;
  if (now_boottime_ns < state.super.last_now ||
      validated_retention_floor_boottime_ns < state.super.last_floor)
    return Status::kClockRollback;
  if (now_boottime_ns < kRetentionNs ||
      validated_retention_floor_boottime_ns > now_boottime_ns - kRetentionNs)
    return Status::kInvalidInput;

  auto next = state.super;
  next.last_now = now_boottime_ns;
  next.last_floor = validated_retention_floor_boottime_ns;
  bool changed = next.last_now != state.super.last_now || next.last_floor != state.super.last_floor;
  Status outcome = Status::kOk;
  while (next.used != 0) {
    const auto to_end = next.ring_bytes - next.head;
    if (to_end < kFrameBytes) {
      if (next.used < to_end) {
        state.poisoned = true;
        state.recovery = Status::kCorrupt;
        return Status::kCorrupt;
      }
      next.used -= to_end;
      next.head = 0;
      changed = true;
      continue;
    }
    Impl::Frame frame{};
    if (!state.read_frame(next.head, frame) || frame.total > to_end || frame.total > next.used) {
      state.poisoned = true;
      state.recovery = Status::kCorrupt;
      return Status::kCorrupt;
    }
    if (frame.state == kWrap) {
      if (frame.total != to_end) return Status::kCorrupt;
      next.used -= frame.total;
      next.head = 0;
      changed = true;
      continue;
    }
    if (frame.state == kPending) return Status::kUnknown;
    if (frame.state == kCommitted && frame.pins != 0) {
      outcome = Status::kPinned;
      break;
    }
    if (frame.state == kCommitted && frame.observed_ns > validated_retention_floor_boottime_ns)
      break;
    if (frame.generation <= next.reclaimed_generation) {
      state.poisoned = true;
      state.recovery = Status::kCorrupt;
      return Status::kCorrupt;
    }
    next.reclaimed_generation = frame.generation;
    next.used -= frame.total;
    next.head += frame.total;
    if (next.head == next.ring_bytes) next.head = 0;
    --next.count;
    changed = true;
  }
  if (next.used == 0) next.head = next.tail;
  if (changed && !state.persist(next)) {
    state.poisoned = true;
    state.recovery = Status::kUnknown;
    return Status::kUnknown;
  }
  return outcome;
}

std::uint64_t EvidenceArchive::byte_capacity() const noexcept { return impl_->config.byte_capacity; }
std::uint64_t EvidenceArchive::bytes_used() const noexcept { return impl_->super.used; }
std::uint32_t EvidenceArchive::live_records() const noexcept { return impl_->super.count; }
std::size_t EvidenceArchive::allocated_scratch_bytes() const noexcept {
  return impl_->config.scratch_capacity;
}
std::size_t EvidenceArchive::allocated_metadata_bytes() const noexcept {
  return sizeof(*this) + sizeof(Impl) + impl_->config.absolute_path.capacity() + 1;
}

}  // namespace kargus::assess
