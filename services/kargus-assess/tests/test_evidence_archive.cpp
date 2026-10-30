#include "kargus/assess/evidence_archive.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <filesystem>
#include <csignal>
#include <span>
#include <string>
#include <stdexcept>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <unistd.h>

using kargus::assess::EvidenceArchive;

namespace {

struct TempDir {
  std::string path;
  TempDir() {
    auto pattern = std::filesystem::canonical(std::filesystem::temp_directory_path()).string() +
                   "/kargus-evidence-archive.XXXXXX";
    std::vector<char> mutable_pattern(pattern.begin(), pattern.end());
    mutable_pattern.push_back('\0');
    const auto* created = ::mkdtemp(mutable_pattern.data());
    assert(created != nullptr);
    path = created;
  }
  ~TempDir() { std::filesystem::remove_all(path); }
  std::string file(const char* name = "archive.bin") const {
    return path + "/" + name;
  }
};

EvidenceArchive::Config config(const std::string& path, std::uint64_t bytes = 1 << 20,
                               std::uint32_t records = 16,
                               std::uint32_t scratch = 1 << 16) {
  return {path, bytes, records, scratch};
}

std::vector<std::uint8_t> payload(std::size_t size, std::uint8_t seed) {
  std::vector<std::uint8_t> result(size);
  for (std::size_t i = 0; i < size; ++i)
    result[i] = static_cast<std::uint8_t>(seed + (i * 17U));
  return result;
}

std::uint64_t read_sequence(int fd, off_t offset) {
  std::array<std::uint8_t, 8> bytes{};
  assert(::pread(fd, bytes.data(), bytes.size(), offset + 8) ==
         static_cast<ssize_t>(bytes.size()));
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < bytes.size(); ++i)
    value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
  return value;
}

void corrupt_latest_superblock(const std::string& path) {
  constexpr off_t kSuperblockBytes = 160;
  const auto fd = ::open(path.c_str(), O_RDWR | O_CLOEXEC);
  assert(fd >= 0);
  const auto first_sequence = read_sequence(fd, 0);
  const auto second_sequence = read_sequence(fd, kSuperblockBytes);
  assert(first_sequence != 0 && second_sequence != 0 &&
         (first_sequence > second_sequence ? first_sequence - second_sequence
                                           : second_sequence - first_sequence) == 1);
  const auto latest_offset = first_sequence > second_sequence ? 0 : kSuperblockBytes;
  const std::uint8_t damaged_magic = 0;
  assert(::pwrite(fd, &damaged_magic, 1, latest_offset) == 1);
  ::close(fd);
}

void test_exact_signed_bytes_reopen_and_stale_generation() {
  TempDir dir;
  const auto bytes = payload(311, 7);
  EvidenceArchive::ArchiveRef old_ref{};
  {
    EvidenceArchive archive(config(dir.file()));
    if (archive.status() != EvidenceArchive::Status::kOk)
      std::fprintf(stderr, "archive open status=%u\n", static_cast<unsigned>(archive.status()));
    assert(archive.status() == EvidenceArchive::Status::kOk);
    EvidenceArchive::Reservation reservation{};
    assert(archive.prepare(bytes, 1'000, reservation) == EvidenceArchive::Status::kOk);
    assert(archive.commit(reservation, old_ref) == EvidenceArchive::Status::kOk);
    std::array<std::uint8_t, 512> output{};
    std::size_t written = 0;
    assert(archive.read_into(old_ref, output, written) == EvidenceArchive::Status::kOk);
    assert(written == bytes.size());
    assert(std::equal(bytes.begin(), bytes.end(), output.begin()));
  }
  {
    EvidenceArchive archive(config(dir.file()));
    assert(archive.status() == EvidenceArchive::Status::kOk);
    assert(archive.recovery_status() == EvidenceArchive::Status::kOk);
    std::array<std::uint8_t, 512> output{};
    std::size_t written = 0;
    assert(archive.read_into(old_ref, output, written) == EvidenceArchive::Status::kOk);
    assert(written == bytes.size());
    assert(std::equal(bytes.begin(), bytes.end(), output.begin()));
    assert(archive.reclaim(61'000'001'000ULL, 1'000) == EvidenceArchive::Status::kOk);
    assert(archive.read_into(old_ref, output, written) == EvidenceArchive::Status::kStaleReference);
    EvidenceArchive::Reservation reservation{};
    const auto newer = payload(97, 9);
    assert(archive.prepare(newer, 61'000'001'001ULL, reservation) ==
           EvidenceArchive::Status::kOk);
    EvidenceArchive::ArchiveRef new_ref{};
    assert(archive.commit(reservation, new_ref) == EvidenceArchive::Status::kOk);
    assert(new_ref.absolute_offset == old_ref.absolute_offset);
    assert(new_ref.generation != old_ref.generation);
    assert(archive.read_into(old_ref, output, written) == EvidenceArchive::Status::kStaleReference);
  }
}

void test_pin_and_floor_contract() {
  TempDir dir;
  const auto bytes = payload(40, 2);
  EvidenceArchive::ArchiveRef ref{};
  {
    EvidenceArchive archive(config(dir.file()));
    assert(archive.status() == EvidenceArchive::Status::kOk);
    EvidenceArchive::Reservation reservation{};
    assert(archive.prepare(bytes, 10'000, reservation) == EvidenceArchive::Status::kOk);
    assert(archive.commit(reservation, ref) == EvidenceArchive::Status::kOk);
    assert(archive.pin(ref) == EvidenceArchive::Status::kOk);
    assert(archive.recovered_pinned_records() == 0);
  }
  EvidenceArchive archive(config(dir.file()));
  assert(archive.status() == EvidenceArchive::Status::kOk);
  assert(archive.recovered_pinned_records() == 1);
  assert(archive.reclaim(60'010'000'000ULL, 10'000) == EvidenceArchive::Status::kPinned);
  assert(archive.reclaim(60'010'000'000ULL, 60'009'999'999ULL) ==
         EvidenceArchive::Status::kInvalidInput);
  assert(archive.unpin(ref) == EvidenceArchive::Status::kOk);
  assert(archive.reclaim(60'009'999'999ULL, 10'000) == EvidenceArchive::Status::kClockRollback);
  assert(archive.reclaim(60'010'000'000ULL, 10'000) == EvidenceArchive::Status::kOk);
  std::array<std::uint8_t, 128> output{};
  std::size_t bytes_read = 0;
  assert(archive.read_into(ref, output, bytes_read) == EvidenceArchive::Status::kStaleReference);
}

void test_private_file_and_locking() {
  TempDir dir;
  const auto path = dir.file();
  EvidenceArchive first(config(path));
  assert(first.status() == EvidenceArchive::Status::kOk);
  EvidenceArchive second(config(path));
  assert(second.status() == EvidenceArchive::Status::kBusy);
  struct stat metadata{};
  assert(::stat(path.c_str(), &metadata) == 0);
  assert((metadata.st_mode & 07777) == 0600 && metadata.st_nlink == 1);

  const auto symlink_path = dir.file("symlink.bin");
  assert(::symlink(path.c_str(), symlink_path.c_str()) == 0);
  EvidenceArchive symlink_archive(config(symlink_path));
  assert(symlink_archive.status() == EvidenceArchive::Status::kUnauthorized);
}

void test_pending_reopen_and_no_auto_reset() {
  TempDir dir;
  const auto data = payload(100, 31);
  const auto path = dir.file();
  {
    EvidenceArchive archive(config(path));
    assert(archive.status() == EvidenceArchive::Status::kOk);
    EvidenceArchive::Reservation reservation{};
    assert(archive.prepare(data, 100, reservation) == EvidenceArchive::Status::kOk);
  }
  {
    EvidenceArchive archive(config(path));
    assert(archive.status() == EvidenceArchive::Status::kOk);
    assert(archive.recovery_status() == EvidenceArchive::Status::kUnknown);
    EvidenceArchive::Reservation reservation{};
    assert(archive.prepare(data, 200, reservation) == EvidenceArchive::Status::kUnknown);
  }
}

void test_pending_preview_is_non_admissible_and_cancel_stales_it() {
  TempDir dir;
  EvidenceArchive archive(config(dir.file()));
  assert(archive.status() == EvidenceArchive::Status::kOk);
  const auto bytes = payload(91, 23);
  EvidenceArchive::Reservation reservation{};
  assert(archive.prepare(bytes, 1'000, reservation) == EvidenceArchive::Status::kOk);
  EvidenceArchive::ArchiveRef preview{};
  assert(archive.describe_pending({reservation.token + 1}, preview) ==
         EvidenceArchive::Status::kInvalidInput);
  assert(archive.describe_pending(reservation, preview) == EvidenceArchive::Status::kOk);
  assert(preview.generation == reservation.token && preview.length == bytes.size());
  std::array<std::uint8_t, 128> output{};
  std::size_t bytes_read = 0;
  assert(archive.read_into(preview, output, bytes_read) == EvidenceArchive::Status::kUnknown);
  assert(bytes_read == 0);
  EvidenceArchive::ArchiveRef committed{};
  assert(archive.commit(reservation, committed) == EvidenceArchive::Status::kOk);
  assert(preview.absolute_offset == committed.absolute_offset &&
         preview.generation == committed.generation && preview.length == committed.length &&
         preview.digest == committed.digest);
  assert(archive.read_into(preview, output, bytes_read) == EvidenceArchive::Status::kOk);
  assert(bytes_read == bytes.size() && std::equal(bytes.begin(), bytes.end(), output.begin()));

  EvidenceArchive::Reservation cancelled_reservation{};
  assert(archive.prepare(bytes, 1'001, cancelled_reservation) == EvidenceArchive::Status::kOk);
  EvidenceArchive::ArchiveRef cancelled_preview{};
  assert(archive.describe_pending(cancelled_reservation, cancelled_preview) ==
         EvidenceArchive::Status::kOk);
  assert(archive.cancel(cancelled_reservation) == EvidenceArchive::Status::kOk);
  assert(archive.read_into(cancelled_preview, output, bytes_read) ==
         EvidenceArchive::Status::kStaleReference);
  assert(bytes_read == 0);
}

void test_capacity_refusal_cancel_and_failed_reservation() {
  TempDir dir;
  EvidenceArchive archive(config(dir.file(), 1024, 8, 512));
  assert(archive.status() == EvidenceArchive::Status::kOk);
  auto oversized = payload(513, 8);
  EvidenceArchive::Reservation reservation{};
  assert(archive.prepare(oversized, 100, reservation) == EvidenceArchive::Status::kInvalidInput);
  assert(archive.bytes_used() == 0 && archive.live_records() == 0);
  auto first = payload(350, 1);
  assert(archive.prepare(first, 100, reservation) == EvidenceArchive::Status::kOk);
  assert(archive.cancel(reservation) == EvidenceArchive::Status::kOk);
  assert(archive.bytes_used() == 0 && archive.live_records() == 0);
  assert(archive.prepare(first, 100, reservation) == EvidenceArchive::Status::kOk);
  EvidenceArchive::ArchiveRef ref{};
  assert(archive.commit(reservation, ref) == EvidenceArchive::Status::kOk);
  assert(ref.generation == 2);
  const auto bytes_before_failure = archive.bytes_used();
  auto second = payload(350, 2);
  assert(archive.prepare(second, 101, reservation) == EvidenceArchive::Status::kResourceLimit);
  assert(archive.bytes_used() == bytes_before_failure && archive.live_records() == 1);
  assert(archive.reclaim(60'000'000'100ULL, 100) == EvidenceArchive::Status::kOk);
  assert(archive.bytes_used() == 0 && archive.live_records() == 0);
  assert(archive.prepare(second, 60'000'000'101ULL, reservation) == EvidenceArchive::Status::kOk);
  EvidenceArchive::ArchiveRef next{};
  assert(archive.commit(reservation, next) == EvidenceArchive::Status::kOk);
  assert(next.generation > ref.generation);
}

void test_partial_write_is_unknown_not_admitted() {
  TempDir dir;
  const auto path = dir.file();
  EvidenceArchive::Reservation reservation{};
  {
    EvidenceArchive archive(config(path, 4096, 8, 512));
    assert(archive.status() == EvidenceArchive::Status::kOk);
    struct rlimit old_limit{};
    assert(::getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    struct stat metadata{};
    assert(::stat(path.c_str(), &metadata) == 0);
    const auto limit = static_cast<rlim_t>(metadata.st_size + 104 + 16);
    if (old_limit.rlim_max >= limit) {
      struct rlimit limited = old_limit;
      limited.rlim_cur = limit;
      auto previous = std::signal(SIGXFSZ, SIG_IGN);
      assert(::setrlimit(RLIMIT_FSIZE, &limited) == 0);
      const auto result = archive.prepare(payload(128, 3), 100, reservation);
      assert(::setrlimit(RLIMIT_FSIZE, &old_limit) == 0);
      std::signal(SIGXFSZ, previous);
      assert(result == EvidenceArchive::Status::kUnknown);
      assert(archive.recovery_status() == EvidenceArchive::Status::kUnknown);
      assert(archive.bytes_used() == 0 && archive.live_records() == 0);
    }
  }
  EvidenceArchive reopened(config(path, 4096, 8, 512));
  assert(reopened.status() == EvidenceArchive::Status::kOk);
  assert(reopened.bytes_used() == 0 && reopened.live_records() == 0);
}

void test_hardlink_rejection_and_payload_corruption() {
  TempDir dir;
  const auto path = dir.file();
  EvidenceArchive::ArchiveRef ref{};
  {
    EvidenceArchive archive(config(path));
    assert(archive.status() == EvidenceArchive::Status::kOk);
    EvidenceArchive::Reservation reservation{};
    assert(archive.prepare(payload(64, 4), 100, reservation) == EvidenceArchive::Status::kOk);
    assert(archive.commit(reservation, ref) == EvidenceArchive::Status::kOk);
    const auto alias = dir.file("hardlink.bin");
    assert(::link(path.c_str(), alias.c_str()) == 0);
    EvidenceArchive hardlink_archive(config(alias));
    assert(hardlink_archive.status() == EvidenceArchive::Status::kUnauthorized);
    assert(::unlink(alias.c_str()) == 0);
  }
  const auto fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
  assert(fd >= 0);
  const std::uint8_t damaged = 0xFF;
  assert(::pwrite(fd, &damaged, 1, static_cast<off_t>(ref.absolute_offset)) == 1);
  ::close(fd);
  EvidenceArchive corrupted(config(path));
  if (corrupted.status() != EvidenceArchive::Status::kCorrupt)
    std::fprintf(stderr, "corrupt open status=%u\n", static_cast<unsigned>(corrupted.status()));
  assert(corrupted.status() == EvidenceArchive::Status::kCorrupt);
}

void test_nofollow_parents_private_mode_and_header_corruption() {
  TempDir dir;
  const auto parent_link = dir.file("linked-dir");
  assert(::symlink(dir.path.c_str(), parent_link.c_str()) == 0);
  EvidenceArchive parent_symlink(config(parent_link + "/archive.bin"));
  assert(parent_symlink.status() == EvidenceArchive::Status::kUnauthorized);

  const auto wrong_mode = dir.file("wrong-mode.bin");
  const auto mode_fd = ::open(wrong_mode.c_str(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644);
  assert(mode_fd >= 0);
  assert(::fchmod(mode_fd, 0644) == 0);
  ::close(mode_fd);
  EvidenceArchive nonprivate(config(wrong_mode));
  assert(nonprivate.status() == EvidenceArchive::Status::kUnauthorized);

  const auto path = dir.file("header-corrupt.bin");
  EvidenceArchive::ArchiveRef ref{};
  {
    EvidenceArchive archive(config(path));
    assert(archive.status() == EvidenceArchive::Status::kOk);
    EvidenceArchive::Reservation reservation{};
    assert(archive.prepare(payload(73, 8), 100, reservation) == EvidenceArchive::Status::kOk);
    assert(archive.commit(reservation, ref) == EvidenceArchive::Status::kOk);
  }
  struct stat before{};
  assert(::stat(path.c_str(), &before) == 0);
  const auto fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
  assert(fd >= 0);
  const std::uint8_t damaged = 0xEE;
  const auto frame_offset = static_cast<off_t>(ref.absolute_offset - 104);
  assert(::pwrite(fd, &damaged, 1, frame_offset + 32) == 1);
  ::close(fd);
  EvidenceArchive corrupted(config(path));
  assert(corrupted.status() == EvidenceArchive::Status::kCorrupt);
  struct stat after{};
  assert(::stat(path.c_str(), &after) == 0);
  assert(after.st_size == before.st_size);
}

void test_corrupt_latest_superblock_never_rolls_back_state() {
  for (unsigned stage = 0; stage < 4; ++stage) {
    TempDir dir;
    const auto path = dir.file("superblock-corrupt.bin");
    EvidenceArchive::ArchiveRef ref{};
    {
      EvidenceArchive archive(config(path));
      assert(archive.status() == EvidenceArchive::Status::kOk);
      EvidenceArchive::Reservation reservation{};
      assert(archive.prepare(payload(80, static_cast<std::uint8_t>(stage)), 100, reservation) ==
             EvidenceArchive::Status::kOk);
      assert(archive.describe_pending(reservation, ref) == EvidenceArchive::Status::kOk);
      if (stage == 2) {
        assert(archive.cancel(reservation) == EvidenceArchive::Status::kOk);
      } else if (stage != 0) {
        assert(archive.commit(reservation, ref) == EvidenceArchive::Status::kOk);
        if (stage == 3)
          assert(archive.reclaim(60'000'000'100ULL, 100) == EvidenceArchive::Status::kOk);
      }
    }
    struct stat before{};
    assert(::stat(path.c_str(), &before) == 0);
    corrupt_latest_superblock(path);
    EvidenceArchive reopened(config(path));
    assert(reopened.status() == EvidenceArchive::Status::kCorrupt);
    std::array<std::uint8_t, 128> output{};
    std::size_t bytes_read = 0;
    assert(reopened.read_into(ref, output, bytes_read) != EvidenceArchive::Status::kOk);
    assert(bytes_read == 0);
    struct stat after{};
    assert(::stat(path.c_str(), &after) == 0 && after.st_size == before.st_size);
  }
}

void test_record_capacity_and_wrap_recovery() {
  TempDir dir;
  const auto path = dir.file();
  EvidenceArchive::ArchiveRef first{};
  EvidenceArchive::ArchiveRef second{};
  EvidenceArchive::ArchiveRef third{};
  {
    EvidenceArchive one_slot(config(dir.file("one-slot.bin"), 1 << 20, 1, 512));
    assert(one_slot.status() == EvidenceArchive::Status::kOk);
    assert(one_slot.allocated_scratch_bytes() == 512);
    assert(one_slot.allocated_metadata_bytes() < 1024);
    EvidenceArchive::Reservation reservation{};
    assert(one_slot.prepare(payload(20, 1), 100, reservation) == EvidenceArchive::Status::kOk);
    assert(one_slot.commit(reservation, first) == EvidenceArchive::Status::kOk);
    assert(one_slot.prepare(payload(20, 2), 101, reservation) == EvidenceArchive::Status::kResourceLimit);
    assert(one_slot.reclaim(60'000'000'100ULL, 100) == EvidenceArchive::Status::kOk);
    assert(one_slot.prepare(payload(20, 2), 60'000'000'101ULL, reservation) ==
           EvidenceArchive::Status::kOk);
    EvidenceArchive::ArchiveRef reclaimed_slot{};
    assert(one_slot.commit(reservation, reclaimed_slot) == EvidenceArchive::Status::kOk);
  }

  EvidenceArchive::Config small = config(path, 1280, 8, 512);
  {
    EvidenceArchive archive(small);
    assert(archive.status() == EvidenceArchive::Status::kOk);
    EvidenceArchive::Reservation reservation{};
    assert(archive.prepare(payload(296, 3), 100, reservation) == EvidenceArchive::Status::kOk);
    assert(archive.commit(reservation, first) == EvidenceArchive::Status::kOk);
    assert(archive.prepare(payload(296, 4), 1'000, reservation) == EvidenceArchive::Status::kOk);
    assert(archive.commit(reservation, second) == EvidenceArchive::Status::kOk);
    assert(archive.reclaim(60'000'000'100ULL, 100) == EvidenceArchive::Status::kOk);
    assert(archive.prepare(payload(89, 5), 60'000'000'101ULL, reservation) ==
           EvidenceArchive::Status::kOk);
    assert(archive.commit(reservation, third) == EvidenceArchive::Status::kOk);
  }
  EvidenceArchive reopened(small);
  assert(reopened.status() == EvidenceArchive::Status::kOk);
  std::array<std::uint8_t, 320> output{};
  std::size_t bytes_read = 0;
  assert(reopened.read_into(first, output, bytes_read) == EvidenceArchive::Status::kStaleReference);
  assert(reopened.read_into(second, output, bytes_read) == EvidenceArchive::Status::kOk);
  assert(bytes_read == 296);
  assert(reopened.read_into(third, output, bytes_read) == EvidenceArchive::Status::kOk);
  assert(bytes_read == 89);
}

struct Inventory {
  EvidenceArchive* archive{};
  std::vector<EvidenceArchive::RecordView> records;
};
bool inventory(void* context, const EvidenceArchive::RecordView& record) {
  auto& state=*static_cast<Inventory*>(context);
  EvidenceArchive::RecordView inspected;
  assert(state.archive->inspect(record.reference, inspected)==EvidenceArchive::Status::kOk);
  assert(inspected.pins==record.pins && inspected.observed_boottime_ns==record.observed_boottime_ns);
  assert(state.archive->pin(record.reference)==EvidenceArchive::Status::kBusy);
  assert(state.archive->unpin(record.reference)==EvidenceArchive::Status::kBusy);
  assert(state.archive->visit_committed(inventory,context)==EvidenceArchive::Status::kBusy);
  state.records.push_back(record);return true;
}
bool stopped_inventory(void*, const EvidenceArchive::RecordView&) {return false;}
bool throwing_inventory(void*, const EvidenceArchive::RecordView&) {throw std::runtime_error("owned inventory failure");}
void test_exact_owner_inventory_is_read_only_and_complete() {
  TempDir dir;EvidenceArchive archive(config(dir.file()));
  EvidenceArchive::ArchiveRef first,second;
  for(std::uint64_t i=1;i<=2;++i) {
    EvidenceArchive::Reservation reservation;EvidenceArchive::ArchiveRef reference;
    const auto bytes=payload(32,static_cast<std::uint8_t>(i));
    assert(archive.prepare(bytes,i,reservation)==EvidenceArchive::Status::kOk);
    assert(archive.commit(reservation,reference)==EvidenceArchive::Status::kOk);
    (i==1?first:second)=reference;
  }
  assert(archive.pin(first)==EvidenceArchive::Status::kOk);
  assert(archive.pin(first)==EvidenceArchive::Status::kOk);
  Inventory state{&archive,{}};
  assert(archive.visit_committed(inventory,&state)==EvidenceArchive::Status::kOk);
  assert(state.records.size()==2 && state.records[0].reference.generation==first.generation);
  assert(state.records[0].pins==2 && state.records[1].pins==0);
  assert(archive.visit_committed(stopped_inventory,nullptr)==EvidenceArchive::Status::kUnknown);
  assert(archive.visit_committed(throwing_inventory,nullptr)==EvidenceArchive::Status::kUnknown);
  assert(archive.unpin(first)==EvidenceArchive::Status::kOk);
  EvidenceArchive::RecordView inspected;
  assert(archive.inspect(first,inspected)==EvidenceArchive::Status::kOk && inspected.pins==1);
  EvidenceArchive::Reservation pending;const auto bytes=payload(8,3);
  assert(archive.prepare(bytes,3,pending)==EvidenceArchive::Status::kOk);
  assert(archive.visit_committed(inventory,&state)==EvidenceArchive::Status::kUnknown);
  assert(archive.cancel(pending)==EvidenceArchive::Status::kOk);
  assert(archive.unpin(first)==EvidenceArchive::Status::kOk);
  assert(archive.reclaim(60'000'000'004ULL,4)==EvidenceArchive::Status::kOk);
  assert(archive.inspect(first,inspected)==EvidenceArchive::Status::kStaleReference);
  assert(inspected.reference.generation==0);
  state.records.clear();
  assert(archive.visit_committed(inventory,&state)==EvidenceArchive::Status::kOk && state.records.empty());
}

}  // namespace

int main() {
  test_exact_signed_bytes_reopen_and_stale_generation();
  test_pin_and_floor_contract();
  test_private_file_and_locking();
  test_pending_reopen_and_no_auto_reset();
  test_pending_preview_is_non_admissible_and_cancel_stales_it();
  test_capacity_refusal_cancel_and_failed_reservation();
  test_partial_write_is_unknown_not_admitted();
  test_hardlink_rejection_and_payload_corruption();
  test_nofollow_parents_private_mode_and_header_corruption();
  test_corrupt_latest_superblock_never_rolls_back_state();
  test_record_capacity_and_wrap_recovery();
  test_exact_owner_inventory_is_read_only_and_complete();
}
