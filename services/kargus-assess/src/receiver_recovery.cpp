#include "kargus/assess/receiver_recovery.hpp"

#include <algorithm>
#include <limits>
#include <string_view>

namespace kargus::assess {
namespace {
bool nonzero(const LocalV2Replay::Digest& digest) noexcept {
    return std::any_of(digest.begin(), digest.end(), [](auto byte) { return byte != 0; });
}
bool valid_boot(const std::array<char, 36>& boot) noexcept {
    bool nonzero_digit = false;
    for (size_t i = 0; i < boot.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (boot[i] != '-') return false;
        } else {
            const char c = boot[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            nonzero_digit = nonzero_digit || c != '0';
        }
    }
    return nonzero_digit;
}
bool valid_snapshot(const LocalV2Replay::Snapshot& snapshot) noexcept {
    if (!valid_boot(snapshot.boot) || snapshot.validated_time_floor == 0 ||
        !nonzero(snapshot.mapping_digest) || !nonzero(snapshot.records_digest)) return false;
    uint32_t count = 0;
    for (size_t i = 0; i < snapshot.watermarks.size(); ++i) {
        const auto& row = snapshot.watermarks[i];
        if (!row.used) {
            if (row != LocalV2Replay::Watermark{}) return false;
            continue;
        }
        ++count;
        if (row.epoch == 0 || row.sequence == 0 || row.generation == 0 ||
            row.generation > std::numeric_limits<uint64_t>::max() / 2 - 1 ||
            row.pending_records > std::min<uint64_t>(row.generation, LocalV2Replay::recent) ||
            (!row.committed && row.pending_records == 0)) return false;
        for (size_t j = 0; j < i; ++j)
            if (snapshot.watermarks[j].used && snapshot.watermarks[j].signer == row.signer) return false;
    }
    return count == snapshot.used_domains;
}
}  // namespace

RecoveryValidation validate_recovery_binding(const RecoveryBinding& saved,
    const RecoveryContext& expected, const RecoveryCheckpointSelection& selected,
    const RecoveryJournalAnchor& journal, const LocalV2Replay::Snapshot& current) noexcept {
    const bool incomplete = saved.replay.history_incomplete || current.history_incomplete;
    const auto result = [&](RecoveryValidationCode code) { return RecoveryValidation{code, incomplete}; };
    if (saved.version != 1 || !valid_boot(expected.boot) || !nonzero(expected.configuration) ||
        !nonzero(expected.model) || !valid_snapshot(saved.replay) || !valid_snapshot(current))
        return result(RecoveryValidationCode::Invalid);
    if (saved.context != expected || saved.replay.boot != expected.boot || current.boot != expected.boot)
        return result(RecoveryValidationCode::ContextMismatch);
    if (saved.checkpoint_generation == 0 || saved.checkpoint_generation != selected.generation ||
        saved.journal_cut != selected.journal_cut || journal.checkpoint_cut != saved.journal_cut ||
        !nonzero(selected.digest) || selected.digest != journal.checkpoint_digest ||
        journal.next_sequence <= saved.journal_cut)
        return result(RecoveryValidationCode::CheckpointMismatch);
    if (current.validated_time_floor < saved.replay.validated_time_floor ||
        (saved.replay.history_incomplete && !current.history_incomplete))
        return result(RecoveryValidationCode::ReplayRollback);
    bool progressed = current.used_domains != saved.replay.used_domains;
    bool pending = false;
    for (const auto& old : saved.replay.watermarks) {
        if (!old.used) continue;
        if (old.pending_records != 0) return result(RecoveryValidationCode::Unknown);
        const LocalV2Replay::Watermark* now = nullptr;
        for (const auto& row : current.watermarks)
            if (row.used && row.signer == old.signer) { now = &row; break; }
        if (!now || now->generation < old.generation || now->epoch < old.epoch ||
            (now->epoch == old.epoch && now->sequence < old.sequence))
            return result(RecoveryValidationCode::ReplayRollback);
        if (now->generation == old.generation) {
            if (now->epoch != old.epoch || now->sequence != old.sequence || now->payload != old.payload)
                return result(RecoveryValidationCode::ReplayConflict);
            if (!now->committed) return result(RecoveryValidationCode::ReplayRollback);
        } else {
            if (now->epoch == old.epoch && now->sequence <= old.sequence)
                return result(RecoveryValidationCode::ReplayConflict);
            progressed = true;
        }
    }
    for (const auto& row : current.watermarks) pending = pending || row.pending_records != 0;
    if (!progressed && saved.replay.records_digest != current.records_digest)
        return result(RecoveryValidationCode::ReplayConflict);
    const bool tail = journal.next_sequence - saved.journal_cut > 1;
    if (progressed && !tail) return result(RecoveryValidationCode::MissingTransactions);
    if (pending) return result(RecoveryValidationCode::Unknown);
    return result(tail ? RecoveryValidationCode::JournalTailRequired : RecoveryValidationCode::Match);
}
}  // namespace kargus::assess
