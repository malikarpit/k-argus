// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#include "kargus/assess/local_v1_custody.hpp"
#include <array>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/wait.h>
#include <unistd.h>

using namespace kargus::assess;
namespace {
const std::string boot = "12345678-1234-1234-1234-123456789abc";
const std::array<uint8_t, 5> original{1, 2, 3, 4, 5};
LocalReplayIdentity identity(std::string_view id = "original", uint64_t sequence = 1) {
    return {boot, "123", id, 10, 42, 7, sequence, 1};
}
std::string bytes(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}
std::array<std::string, 4> snapshot(const LocalV1Custody::Config& config, const std::string& replay) {
    return {bytes(config.archive.absolute_path), bytes(replay),
            bytes(config.index_prefix + ".event-ids"), bytes(config.index_prefix + ".sequences")};
}
}

int main() {
    char pattern[] = "/tmp/kargus-v1-custody-XXXXXX";
    char* made = ::mkdtemp(pattern); assert(made);
    const std::string root = std::filesystem::canonical(made).string();
    const LocalV1Custody::Config config{{root + "/history.archive", 8192, 3, 65536}, root + "/index"};
    EvidenceArchive::ArchiveRef retained;
    std::string error;
    {
        LocalReplayGuard replay; assert(replay.open(root + "/replay", boot, 100, error));
        LocalV1Custody store(config, boot, 100, replay); assert(store.ready());
        auto result = store.admit(identity(), 120, original, 101);
        assert(result.outcome == LocalV1Custody::Outcome::Admitted);
        retained = result.reference;
        const auto before = snapshot(config, root + "/replay");
        // Independent identity dimensions: neither a changed sequence nor a
        // changed event ID can rewrap the same local observation as a new one.
        assert(store.admit(identity("original", 2), 200, original, 102).reason == LocalReplayResult::REPLAYED);
        assert(store.admit(identity("replacement", 1), 200, original, 103).reason == LocalReplayResult::REPLAYED);
        auto cross_process_sequence = identity("different-process", 1);
        cross_process_sequence.pid = 43; cross_process_sequence.birth_ns = 11;
        assert(store.admit(cross_process_sequence, 200, original, 104).reason == LocalReplayResult::REPLAYED);
        auto changed_anchor_id = identity("original", 3);
        changed_anchor_id.pid = 44; changed_anchor_id.birth_ns = 12;
        assert(store.admit(changed_anchor_id, 200, original, 105).reason == LocalReplayResult::REPLAYED);
        assert(store.admit(identity(), 200, original, 121).reason == LocalReplayResult::REPLAYED);
        assert(snapshot(config, root + "/replay") == before);
        assert(store.admit(identity("expired", 2), 121, original, 121).reason == LocalReplayResult::EXPIRED);
        assert(snapshot(config, root + "/replay") == before);
        std::array<uint8_t, 16> output{}; size_t count{};
        assert(store.archive().read_into(retained, output, count) == EvidenceArchive::Status::kOk);
        assert(count == original.size() && std::equal(original.begin(), original.end(), output.begin()));
    }
    {
        LocalReplayGuard replay; assert(replay.open(root + "/replay", boot, 130, error));
        LocalV1Custody store(config, boot, 130, replay); assert(store.ready());
        assert(store.admit(identity("original", 3), 300, original, 131).reason == LocalReplayResult::REPLAYED);
        assert(store.admit(identity("new", 2), 300, original, 132).outcome == LocalV1Custody::Outcome::Admitted);
        assert(store.admit(identity("newest", 3), 300, original, 133).outcome == LocalV1Custody::Outcome::Admitted);
        const auto before = snapshot(config, root + "/replay");
        const auto full = store.admit(identity("overflow", 4), 300, original, 134);
        assert(full.outcome == LocalV1Custody::Outcome::Rejected && full.reason == LocalReplayResult::RESOURCE_LIMIT);
        assert(snapshot(config, root + "/replay") == before);
        // Storage exhaustion must not consume any replay dimension.
        assert(replay.inspect(identity("overflow", 4), 300, 134) == LocalReplayResult::ADMITTED);
        auto other_boot = identity("boot-mismatch", 4);
        other_boot.boot_id = "12345678-1234-1234-1234-123456789abd";
        assert(store.admit(other_boot, 300, original, 134).reason == LocalReplayResult::WRONG_BOOT);
    }
    // A process dies with exact custody retained. Reopening may refuse retry,
    // but can never publish it as a second accepted observation.
    const LocalV1Custody::Config crash{{root + "/crash.archive", 8192, 3, 65536}, root + "/crash-index"};
    const pid_t child = ::fork(); assert(child >= 0);
    if (child == 0) {
        LocalReplayGuard replay;
        if (!replay.open(root + "/crash-replay", boot, 200, error)) _exit(2);
        LocalV1Custody store(crash, boot, 200, replay);
        const auto result = store.admit(identity(), 210, original, 201);
        _exit(result.outcome == LocalV1Custody::Outcome::Admitted ? 0 : 3);
    }
    int status{}; assert(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    {
        LocalReplayGuard replay; assert(replay.open(root + "/crash-replay", boot, 220, error));
        LocalV1Custody store(crash, boot, 220, replay); assert(store.ready());
        assert(store.admit(identity(), 400, original, 221).reason == LocalReplayResult::REPLAYED);
        assert(store.admit(identity("fresh", 2), 400, original, 222).outcome == LocalV1Custody::Outcome::Admitted);
        assert(store.admit(identity("clock-fault", 3), 400, original, 219).outcome == LocalV1Custody::Outcome::Unknown);
        assert(!store.ready());
        assert(store.admit(identity("after-clock-fault", 4), 400, original, 223).outcome == LocalV1Custody::Outcome::Unknown);
    }
    // Independent deletion of one refusal index cannot silently empty history.
    assert(::unlink((crash.index_prefix + ".event-ids").c_str()) == 0);
    {
        const auto before = bytes(crash.archive.absolute_path);
        LocalReplayGuard replay; assert(replay.open(root + "/crash-replay", boot, 230, error));
        LocalV1Custody store(crash, boot, 230, replay); assert(!store.ready());
        assert(store.admit(identity(), 400, original, 231).outcome == LocalV1Custody::Outcome::Unknown);
        assert(bytes(crash.archive.absolute_path) == before);
    }
    // Test the actual signed v1 ID convention and its producer restart scope.
    const LocalV1Custody::Config sessions{{root + "/sessions.archive", 8192, 8, 65536}, root + "/sessions-index"};
    {
        const std::string signer(32, 'a');
        const std::string first = "ev1-" + signer + "-1-ev-1-42";
        const std::string second = "ev1-" + signer + "-2-ev-1-42";
        const std::string conflict = "ev1-" + signer + "-1-ev-2-42";
        LocalReplayGuard replay; assert(replay.open(root + "/sessions-replay", boot, 300, error));
        LocalV1Custody store(sessions, boot, 300, replay); assert(store.ready());
        assert(store.admit(identity(first), 310, original, 301, signer).outcome == LocalV1Custody::Outcome::Admitted);
        assert(store.admit(identity(second), 400, original, 311, signer).outcome == LocalV1Custody::Outcome::Admitted);
        assert(store.admit(identity(conflict), 400, original, 312, signer).reason == LocalReplayResult::REPLAYED);
        assert(store.admit(identity(first, 3), 400, original, 313, signer).reason == LocalReplayResult::REPLAYED);
        const auto before = snapshot(sessions, root + "/sessions-replay");
        assert(store.admit(identity("ev1-malformed", 4), 400, original, 314, signer).outcome == LocalV1Custody::Outcome::Rejected);
        assert(snapshot(sessions, root + "/sessions-replay") == before);
    }
    // Interrupted archive preparation is not recovered as accepted custody.
    const LocalV1Custody::Config pending{{root + "/pending.archive", 8192, 3, 65536}, root + "/pending-index"};
    {
        EvidenceArchive archive(pending.archive);
        EvidenceArchive::Reservation reservation;
        assert(archive.prepare(original, 400, reservation) == EvidenceArchive::Status::kOk);
    }
    {
        LocalReplayGuard replay; assert(replay.open(root + "/pending-replay", boot, 410, error));
        LocalV1Custody store(pending, boot, 410, replay); assert(!store.ready());
        assert(store.admit(identity(), 500, original, 411).outcome == LocalV1Custody::Outcome::Unknown);
    }
    // Per-boot storage never compares old/new BOOTTIME values or erases old
    // custody. The existing files reduce the new boot's shared byte budget.
    const auto first_boot = LocalV1Custody::directory_config(root + "/boots", boot);
    assert(first_boot);
    {
        LocalReplayGuard replay; assert(replay.open(root + "/boots-replay", boot, 500, error));
        LocalV1Custody store(*first_boot, boot, 500, replay); assert(store.ready());
        assert(store.admit(identity(), 600, original, 501).outcome == LocalV1Custody::Outcome::Admitted);
    }
    const auto old_bytes = bytes(first_boot->archive.absolute_path);
    const std::string next_boot = "12345678-1234-1234-1234-123456789abd";
    const auto second_boot = LocalV1Custody::directory_config(root + "/boots", next_boot);
    assert(second_boot && second_boot->archive.byte_capacity < first_boot->archive.byte_capacity);
    {
        LocalReplayGuard replay; assert(replay.open(root + "/boots-replay", next_boot, 1, error));
        LocalV1Custody store(*second_boot, next_boot, 1, replay); assert(store.ready());
        assert(store.admit(identity(), 600, original, 2).reason == LocalReplayResult::WRONG_BOOT);
        auto fresh = identity(); fresh.boot_id = next_boot;
        assert(store.admit(fresh, 100, original, 3).outcome == LocalV1Custody::Outcome::Admitted);
    }
    assert(bytes(first_boot->archive.absolute_path) == old_bytes);
    std::filesystem::remove_all(root);
    std::cout << "PASS local-v1 custody: exact bytes, independent replay dimensions, immutable expiry, reopen/process exit, exhaustion, boot and sticky clock refusal\n";
}
