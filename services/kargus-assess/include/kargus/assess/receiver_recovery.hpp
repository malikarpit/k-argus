#pragma once

#include "kargus/assess/local_v2_replay.hpp"

namespace kargus::assess {

// Receiver-private recovery metadata. None of these values grants admission or
// execution authority; the later coordinator reconciles all participants.
enum class RecoveryState { Closed, Restoring, Ready, Unknown, Failed };
struct RecoveryContext {
    std::array<char, 36> boot{};
    LocalV2Replay::Digest configuration{}, model{};
    friend bool operator==(const RecoveryContext&, const RecoveryContext&) = default;
};
struct RecoveryBinding {
    uint32_t version{1};
    RecoveryContext context{};
    uint64_t checkpoint_generation{}, journal_cut{};
    LocalV2Replay::Snapshot replay{};
};
struct RecoveryCheckpointSelection {
    uint64_t generation{}, journal_cut{};
    LocalV2Replay::Digest digest{};
};
struct RecoveryJournalAnchor {
    uint64_t checkpoint_cut{}, next_sequence{};
    LocalV2Replay::Digest checkpoint_digest{};
};
enum class RecoveryValidationCode {
    Match, JournalTailRequired, Unknown, Invalid, ContextMismatch,
    CheckpointMismatch, ReplayRollback, ReplayConflict, MissingTransactions,
};
struct RecoveryValidation {
    RecoveryValidationCode code{RecoveryValidationCode::Invalid};
    bool history_incomplete{true};
};
// Inputs come from validated private storage. A Match only closes the replay/
// generation binding check, not graph/owner/work restoration or current trust.
RecoveryValidation validate_recovery_binding(const RecoveryBinding& saved,
    const RecoveryContext& expected, const RecoveryCheckpointSelection& selected,
    const RecoveryJournalAnchor& journal, const LocalV2Replay::Snapshot& current) noexcept;

}  // namespace kargus::assess
