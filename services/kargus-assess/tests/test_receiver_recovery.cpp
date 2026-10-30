#include "kargus/assess/receiver_recovery.hpp"

#include <algorithm>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>
#include <unistd.h>

using namespace kargus::assess;
int main() {
    char pattern[] = "/tmp/kargus-recovery-binding-XXXXXX";
    const auto* made = ::mkdtemp(pattern); assert(made);
    const auto path = std::string(made) + "/replay";
    const std::string boot = "12345678-1234-1234-1234-123456789abc";
    LocalV2Replay replay; std::string error;
    assert(replay.open(path, boot, 100, error));
    LocalV2Replay::Digest signer{}, payload{}; signer[0] = 1; payload[0] = 9;
    auto prepared = replay.prepare(signer, boot, 7, 1, payload, 101);
    assert(prepared.ticket && replay.commit(*prepared.ticket));
    RecoveryBinding binding{};
    std::copy(boot.begin(), boot.end(), binding.context.boot.begin());
    binding.context.configuration[0] = 2; binding.context.model[0] = 3;
    binding.checkpoint_generation = 1; binding.journal_cut = 5;
    assert(replay.inspect(binding.replay) == LocalV2Replay::InspectionStatus::Ok);
    RecoveryCheckpointSelection selected{1, 5, {}}; selected.digest[0] = 4;
    RecoveryJournalAnchor journal{5, 6, selected.digest};
    auto bytes = [&] { std::ifstream stream(path, std::ios::binary); return std::vector<char>(std::istreambuf_iterator<char>(stream), {}); };
    const auto before = bytes();
    auto validate = [&](const auto& saved, const auto& current) {
        return validate_recovery_binding(saved, binding.context, selected, journal, current);
    };
    assert(validate(binding, binding.replay).code == RecoveryValidationCode::Match);
    auto bad = binding; ++bad.version;
    assert(validate(bad, binding.replay).code == RecoveryValidationCode::Invalid);
    bad = binding; bad.context.configuration[0] ^= 1;
    assert(validate(bad, binding.replay).code == RecoveryValidationCode::ContextMismatch);
    bad = binding; ++bad.checkpoint_generation;
    assert(validate(bad, binding.replay).code == RecoveryValidationCode::CheckpointMismatch);
    auto current = binding.replay; --current.watermarks[0].sequence;
    assert(validate(binding, current).code != RecoveryValidationCode::Match);
    current = binding.replay; current.watermarks[0].payload[0] ^= 1;
    assert(validate(binding, current).code == RecoveryValidationCode::ReplayConflict);
    current = binding.replay; current.records_digest[0] ^= 1;
    assert(validate(binding, current).code == RecoveryValidationCode::ReplayConflict);
    bad = binding; bad.replay.history_incomplete = true;
    assert(validate(bad, binding.replay).code == RecoveryValidationCode::ReplayRollback);
    assert(bytes() == before);
    prepared = replay.prepare(signer, boot, 7, 2, payload, 102);
    assert(prepared.ticket && replay.commit(*prepared.ticket));
    assert(replay.inspect(current) == LocalV2Replay::InspectionStatus::Ok);
    assert(validate(binding, current).code == RecoveryValidationCode::MissingTransactions);
    ++journal.next_sequence;
    assert(validate(binding, current).code == RecoveryValidationCode::JournalTailRequired);
    prepared = replay.prepare(signer, boot, 7, 3, payload, 103); assert(prepared.ticket);
    assert(replay.inspect(current) == LocalV2Replay::InspectionStatus::Ok);
    assert(validate(binding, current).code == RecoveryValidationCode::Unknown);
    assert(replay.commit(*prepared.ticket));
    assert(replay.inspect(current) == LocalV2Replay::InspectionStatus::Ok);
    auto older = current; older.watermarks[0].generation = 0;
    assert(validate(binding, older).code != RecoveryValidationCode::Match);
    auto wrong_journal = journal; wrong_journal.checkpoint_digest[0] ^= 1;
    assert(validate_recovery_binding(binding, binding.context, selected, wrong_journal, current).code == RecoveryValidationCode::CheckpointMismatch);
    const auto final_bytes = bytes();
    assert(validate(binding, current).code == RecoveryValidationCode::JournalTailRequired);
    assert(bytes() == final_bytes);
    std::filesystem::remove_all(made);
    std::cout << "receiver recovery binding tests: PASS\n";
}
