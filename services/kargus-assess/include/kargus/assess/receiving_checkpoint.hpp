#pragma once

#include "kargus/assess/receiving_journal.hpp"
#include <optional>

namespace kargus::assess {

// Two bounded private checkpoint slots. The journal selects an exact committed
// descriptor, never whichever file happens to look newest after a crash.
// Payloads are streamed and checked before a restore consumer can see them.
class ReceivingCheckpoint {
 public:
  using Status = ReceivingJournal::Status;
  using Digest = ReceivingJournal::Digest;
  using Write = RetainedState::CheckpointWrite;
  using Read = RetainedState::CheckpointRead;
  using Producer = bool (*)(void*, Write, void*);
  using Consumer = bool (*)(void*, Read, void*);
  struct Config {
    std::string absolute_path_prefix;
    std::array<std::uint8_t,16> boot_id{};
    std::uint64_t payload_capacity{};
  };
  struct Descriptor {
    std::uint64_t generation{}, journal_cut{}, payload_bytes{};
    Digest digest{};  // BLAKE3 header binding: generation, boot, cut and body hash.
    friend bool operator==(const Descriptor&,const Descriptor&)=default;
  };
  explicit ReceivingCheckpoint(const Config& config);
  ~ReceivingCheckpoint();
  ReceivingCheckpoint(const ReceivingCheckpoint&)=delete;
  ReceivingCheckpoint& operator=(const ReceivingCheckpoint&)=delete;
  Status status()const noexcept;
  // protected_checkpoint is the descriptor referenced by the committed journal.
  // It cannot be overwritten, even if a newer unreferenced slot is incomplete.
  Status save(std::uint64_t generation,std::uint64_t journal_cut,
      std::uint64_t payload_bytes,Producer producer,void* context,
      const std::optional<Descriptor>& protected_checkpoint,Descriptor& out);
  Status validate(const Descriptor& descriptor)const;
  Status find(std::uint64_t journal_cut,const Digest& digest,Descriptor& out)const;
  // The consumer must target unpublished disposable state. Discard it unless
  // kOk is returned; this generic layer cannot roll back consumer side effects.
  Status restore(const Descriptor& descriptor,Consumer consumer,void* context)const;
  std::size_t resident_metadata_bytes()const noexcept;
  std::uint64_t file_byte_ceiling()const noexcept;
 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace kargus::assess
