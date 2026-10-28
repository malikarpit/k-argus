// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#include "kargus/assess/local_replay.hpp"
#include <cassert>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using kargus::assess::LocalReplayGuard;
using kargus::assess::LocalReplayIdentity;
using kargus::assess::LocalReplayResult;

namespace {
const std::string boot = "12345678-1234-1234-1234-123456789abc";
const std::string next_boot = "12345678-1234-1234-1234-123456789abd";
LocalReplayIdentity identity(std::string_view event = "owned-event") {
    return {boot, "owned-cgroup", event, 10, 42, 7, 1, 1};
}
void open_ok(LocalReplayGuard& guard, const std::string& path, uint64_t now = 100) {
    std::string error;
    assert(guard.open(path, boot, now, error));
}
}

int main() {
    char pattern[] = "/tmp/kargus-local-replay-XXXXXX";
    char* directory = ::mkdtemp(pattern);
    assert(directory);
    const std::string root(directory);
    std::string error;
    {
        LocalReplayGuard first;
        open_ok(first, root + "/restart");
        assert(first.admit(identity(), 1000, 101) == LocalReplayResult::ADMITTED);
        assert(first.admit(identity(), 2000, 102) == LocalReplayResult::REPLAYED);
        LocalReplayGuard contender;
        assert(!contender.open(root + "/restart", boot, 103, error));
    }
    {
        LocalReplayGuard restarted;
        open_ok(restarted, root + "/restart", 104);
        assert(restarted.admit(identity(), 1000, 105) == LocalReplayResult::REPLAYED);
        assert(restarted.admit(identity("fresh-control"), 1000, 106) == LocalReplayResult::ADMITTED);
        assert(restarted.admit(identity("expired"), 106, 106) == LocalReplayResult::EXPIRED);
        auto other_scope = identity();
        other_scope.birth_ns = 11;
        assert(restarted.admit(other_scope, 1000, 107) == LocalReplayResult::ADMITTED);
        assert(restarted.admit(identity(), 1000, 106) == LocalReplayResult::UNAVAILABLE);
        assert(restarted.admit(identity("after-clock-rollback"), 1000, 108) == LocalReplayResult::UNAVAILABLE);
    }
    // Independent parent observes successful insertion, kills the child without
    // destructors, then opens a different receiver instance on the same mapping.
    int ready[2];
    assert(::pipe(ready) == 0);
    const pid_t child = ::fork();
    assert(child >= 0);
    if (child == 0) {
        ::close(ready[0]);
        LocalReplayGuard guard;
        open_ok(guard, root + "/crash");
        assert(guard.admit(identity(), 1000, 101) == LocalReplayResult::ADMITTED);
        const char completed = '1';
        assert(::write(ready[1], &completed, 1) == 1);
        for (;;) ::pause();
    }
    ::close(ready[1]);
    char completed = 0;
    assert(::read(ready[0], &completed, 1) == 1 && completed == '1');
    ::close(ready[0]);
    assert(::kill(child, SIGKILL) == 0);
    int status = 0;
    assert(::waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    {
        LocalReplayGuard recovered;
        open_ok(recovered, root + "/crash", 102);
        assert(recovered.admit(identity(), 1000, 103) == LocalReplayResult::REPLAYED);
    }
    // New host boot retires only a well-formed old journal; old signed boot
    // identities remain rejected even though monotonic time starts over.
    {
        LocalReplayGuard rebooted;
        assert(rebooted.open(root + "/restart", next_boot, 1, error));
        assert(rebooted.admit(identity(), 1000, 2) == LocalReplayResult::WRONG_BOOT);
        auto new_identity = identity();
        new_identity.boot_id = next_boot;
        assert(rebooted.admit(new_identity, 1000, 3) == LocalReplayResult::ADMITTED);
    }
    assert(::symlink((root + "/crash").c_str(), (root + "/symlink").c_str()) == 0);
    { LocalReplayGuard guard; assert(!guard.open(root + "/symlink", boot, 100, error)); }
    assert(::link((root + "/crash").c_str(), (root + "/hardlink").c_str()) == 0);
    { LocalReplayGuard guard; assert(!guard.open(root + "/hardlink", boot, 100, error)); }
    assert(::unlink((root + "/hardlink").c_str()) == 0);
    assert(::chmod((root + "/crash").c_str(), 0644) == 0);
    { LocalReplayGuard guard; assert(!guard.open(root + "/crash", boot, 100, error)); }
    assert(::chmod((root + "/crash").c_str(), 0600) == 0);
    assert(::mkfifo((root + "/fifo").c_str(), 0600) == 0);
    { LocalReplayGuard guard; assert(!guard.open(root + "/fifo", boot, 100, error)); }
    assert(::mkdir((root + "/unsafe").c_str(), 0777) == 0);
    assert(::chmod((root + "/unsafe").c_str(), 0777) == 0);
    { LocalReplayGuard guard; assert(!guard.open(root + "/unsafe/replay", boot, 100, error)); }
    {
        const int fd = ::open((root + "/crash").c_str(), O_RDWR);
        assert(fd >= 0);
        const char torn = 'x';
        assert(::pwrite(fd, &torn, 1, LocalReplayGuard::header_bytes) == 1);
        assert(::close(fd) == 0);
        LocalReplayGuard guard;
        assert(!guard.open(root + "/crash", boot, 102, error));
        assert(error == "INVALID_INPUT");
    }
    {
        LocalReplayGuard guard;
        open_ok(guard, root + "/capacity");
        for (size_t i = 0; i < LocalReplayGuard::capacity; ++i) {
            const std::string event = std::to_string(i);
            assert(guard.admit(identity(event), 1000, 101) == LocalReplayResult::ADMITTED);
        }
        assert(guard.admit(identity("overflow"), 1000, 102) == LocalReplayResult::RESOURCE_LIMIT);
        assert(guard.admit(identity("0"), 1000, 103) == LocalReplayResult::REPLAYED);
        assert(guard.admit(identity("expired-slot-control"), 2000, 1000) == LocalReplayResult::ADMITTED);
        struct stat info{};
        assert(::stat((root + "/capacity").c_str(), &info) == 0);
        assert(info.st_size == static_cast<off_t>(LocalReplayGuard::mapping_bytes));
    }
    {
        LocalReplayGuard restarted;
        open_ok(restarted, root + "/capacity", 1001);
        assert(restarted.admit(identity("expired-slot-control"), 2000, 1002) == LocalReplayResult::REPLAYED);
        assert(restarted.admit(identity("next-control"), 2000, 1003) == LocalReplayResult::ADMITTED);
    }
    std::filesystem::remove_all(root);
    std::cout << "PASS local replay: restart, SIGKILL, boot, scope, expiry, lock, unsafe state, corruption, bounded exhaustion/reuse\n";
}
