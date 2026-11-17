// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
#include "kargus/assess/local_replay.hpp"
#include "blake3.h"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif

namespace kargus::assess {
namespace {
constexpr std::array<uint8_t, 8> magic{'K', 'A', 'R', 'G', 'R', 'P', '0', '1'};
uint64_t read64(const uint8_t* p) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) value |= static_cast<uint64_t>(p[i]) << (i * 8);
    return value;
}
void write64(uint8_t* p, uint64_t value) {
    for (size_t i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(value >> (i * 8));
}
std::array<uint8_t, 32> hash(const uint8_t* p, size_t size) {
    std::array<uint8_t, 32> result{};
    blake3_hasher state;
    blake3_hasher_init(&state);
    blake3_hasher_update(&state, p, size);
    blake3_hasher_finalize(&state, result.data(), result.size());
    return result;
}
bool zero(const uint8_t* p, size_t size) {
    return std::all_of(p, p + size, [](uint8_t byte) { return byte == 0; });
}
bool canonical_boot(std::string_view id) {
    if (id.size() != 36 || id == "00000000-0000-0000-0000-000000000000") return false;
    for (size_t i = 0; i < id.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (id[i] != '-') return false;
        } else if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'f'))) return false;
    }
    return true;
}
std::array<uint8_t, 32> identity_hash(const LocalReplayIdentity& identity) {
    blake3_hasher state;
    blake3_hasher_init(&state);
    constexpr char domain[] = "kargus-local-replay-v1";
    blake3_hasher_update(&state, domain, sizeof(domain));
    auto number = [&](uint64_t value) {
        std::array<uint8_t, 8> encoded{};
        write64(encoded.data(), value);
        blake3_hasher_update(&state, encoded.data(), encoded.size());
    };
    auto text = [&](std::string_view value) {
        number(value.size());
        blake3_hasher_update(&state, value.data(), value.size());
    };
    text(identity.boot_id); text(identity.cgroup_id); text(identity.event_id);
    number(identity.birth_ns); number(identity.pid); number(identity.mount_namespace);
    number(identity.sequence); number(identity.modality);
    std::array<uint8_t, 32> result{};
    blake3_hasher_finalize(&state, result.data(), result.size());
    return result;
}
} // namespace

LocalReplayGuard::~LocalReplayGuard() {
    if (mapping_) ::munmap(mapping_, mapping_bytes);
    if (fd_ >= 0) ::close(fd_);
}

bool LocalReplayGuard::host_boot_id(std::string& result) {
#ifdef __linux__
    std::ifstream input("/proc/sys/kernel/random/boot_id");
    if (!std::getline(input, result)) return false;
#elif defined(__APPLE__)
    std::array<char, 64> buffer{};
    size_t size = buffer.size();
    if (::sysctlbyname("kern.bootsessionuuid", buffer.data(), &size, nullptr, 0) != 0 || size == 0 || size > buffer.size()) return false;
    result.assign(buffer.data(), strnlen(buffer.data(), size));
    for (char& byte : result) if (byte >= 'A' && byte <= 'F') byte = static_cast<char>(byte - 'A' + 'a');
#else
    return false;
#endif
    return canonical_boot(result);
}

uint8_t* LocalReplayGuard::record(size_t slot) const { return mapping_ + header_bytes + slot * record_bytes; }
size_t LocalReplayGuard::home(const std::array<uint8_t, 32>& digest) const { return read64(digest.data()) & (index_capacity - 1); }
size_t LocalReplayGuard::find(const std::array<uint8_t, 32>& digest) const {
    for (size_t n = 0; n < probe_limit; ++n) {
        const size_t position = (home(digest) + n) & (index_capacity - 1);
        const uint32_t value = index_[position];
        if (value == 0) return index_capacity;
        if (value != tombstone && std::memcmp(record(value - 1), digest.data(), digest.size()) == 0) return position;
    }
    return index_capacity;
}
size_t LocalReplayGuard::insertion(const std::array<uint8_t, 32>& digest) const {
    for (size_t n = 0; n < probe_limit; ++n) {
        const size_t position = (home(digest) + n) & (index_capacity - 1);
        if (index_[position] == 0 || index_[position] == tombstone) return position;
    }
    return index_capacity;
}
void LocalReplayGuard::erase(const std::array<uint8_t, 32>& digest, size_t slot) {
    const size_t position = find(digest);
    if (position != index_capacity && index_[position] == slot + 1) index_[position] = tombstone;
}

bool LocalReplayGuard::open(const std::string& path, const std::string& boot_id, uint64_t now_ns, std::string& error) {
    auto fail = [&](const char* reason) { error = reason; return false; };
    if (fd_ >= 0 || !canonical_boot(boot_id) || now_ns == 0) return fail("INVALID_INPUT");
    const auto slash = path.find_last_of('/');
    if (slash == std::string::npos || slash + 1 == path.size()) return fail("INVALID_INPUT");
    const std::string parent = slash == 0 ? "/" : path.substr(0, slash);
    const std::string name = path.substr(slash + 1);
    if (name == "." || name == "..") return fail("INVALID_INPUT");
    const int directory = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0) return fail("DEPENDENCY_UNAVAILABLE");
    struct stat parent_stat{};
    if (::fstat(directory, &parent_stat) != 0 || parent_stat.st_uid != ::geteuid() || (parent_stat.st_mode & 0022) != 0) {
        ::close(directory); return fail("UNAUTHORIZED");
    }
    bool created = false;
    fd_ = ::openat(directory, name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd_ >= 0) created = true;
    else if (errno == EEXIST) fd_ = ::openat(directory, name.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd_ < 0) { ::close(directory); return fail("DEPENDENCY_UNAVAILABLE"); }
    struct stat file_stat{};
    if (::fstat(fd_, &file_stat) != 0 || !S_ISREG(file_stat.st_mode) || file_stat.st_uid != ::geteuid() ||
        (file_stat.st_mode & 07777) != 0600 || file_stat.st_nlink != 1 || ::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
        ::close(directory); return fail("UNAUTHORIZED");
    }
    if ((created && ::ftruncate(fd_, mapping_bytes) != 0) || (!created && file_stat.st_size != static_cast<off_t>(mapping_bytes))) {
        ::close(directory); return fail("INVALID_INPUT");
    }
    void* mapped = ::mmap(nullptr, mapping_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
    if (mapped == MAP_FAILED) { ::close(directory); return fail("DEPENDENCY_UNAVAILABLE"); }
    mapping_ = static_cast<uint8_t*>(mapped);
    bool new_boot = false;
    if (!created) {
        const auto checksum = hash(mapping_, header_bytes - 32);
        if (!std::equal(magic.begin(), magic.end(), mapping_) || read64(mapping_ + 8) != capacity ||
            !std::equal(checksum.begin(), checksum.end(), mapping_ + header_bytes - 32) ||
            !canonical_boot(std::string_view(reinterpret_cast<char*>(mapping_ + 16), 36)) ||
            !zero(mapping_ + 52, header_bytes - 32 - 52)) {
            ::close(directory); return fail("INVALID_INPUT");
        }
        new_boot = std::memcmp(mapping_ + 16, boot_id.data(), 36) != 0;
        // Even expired records must be well formed. Torn/corrupt state never
        // silently becomes an empty replay window after a restart.
        for (size_t slot = 0; slot < capacity; ++slot) {
            const uint8_t* entry = record(slot);
            if (zero(entry, record_bytes)) continue;
            const auto digest = hash(entry, 40);
            if (read64(entry + 32) == 0 || !std::equal(digest.begin(), digest.end(), entry + 40)) {
                ::close(directory); return fail("INVALID_INPUT");
            }
        }
    }
    if (created || new_boot) {
        std::memset(mapping_, 0, mapping_bytes);
        std::copy(magic.begin(), magic.end(), mapping_);
        write64(mapping_ + 8, capacity);
        std::memcpy(mapping_ + 16, boot_id.data(), 36);
        const auto checksum = hash(mapping_, header_bytes - 32);
        std::copy(checksum.begin(), checksum.end(), mapping_ + header_bytes - 32);
        if (::msync(mapping_, mapping_bytes, MS_SYNC) != 0 || ::fsync(fd_) != 0 || (created && ::fsync(directory) != 0)) {
            ::close(directory); return fail("DEPENDENCY_UNAVAILABLE");
        }
    }
    ::close(directory);
    boot_id_ = boot_id;
    index_ = std::make_unique<uint32_t[]>(index_capacity);
    for (size_t slot = 0; slot < capacity; ++slot) {
        const uint8_t* entry = record(slot);
        if (read64(entry + 32) <= now_ns) continue;
        std::array<uint8_t, 32> digest{};
        std::copy_n(entry, digest.size(), digest.begin());
        if (find(digest) != index_capacity) return fail("INVALID_INPUT");
        const size_t position = insertion(digest);
        if (position == index_capacity) return fail("RESOURCE_LIMIT");
        index_[position] = static_cast<uint32_t>(slot + 1);
    }
    last_now_ = now_ns;
    ready_ = true;
    return true;
}

size_t LocalReplayGuard::stored_records() const {
    if (!ready_) return 0;
    size_t count = 0;
    for (size_t slot = 0; slot < capacity; ++slot)
        if (read64(record(slot) + 32) != 0) ++count;
    return count;
}

LocalReplayResult LocalReplayGuard::inspect(const LocalReplayIdentity& identity, uint64_t expiry_ns, uint64_t now_ns) const {
    if (!ready_ || now_ns == 0 || now_ns < last_now_) return LocalReplayResult::UNAVAILABLE;
    if (identity.boot_id != boot_id_) return LocalReplayResult::WRONG_BOOT;
    if (identity.event_id.empty() || identity.cgroup_id.empty() || identity.birth_ns == 0 || identity.pid == 0 || identity.mount_namespace == 0) return LocalReplayResult::UNAVAILABLE;
    if (expiry_ns <= now_ns) return LocalReplayResult::EXPIRED;
    const auto digest = identity_hash(identity);
    const size_t existing = find(digest);
    if (existing != index_capacity && read64(record(index_[existing] - 1) + 32) > now_ns) return LocalReplayResult::REPLAYED;
    bool room = false;
    for (size_t n = 0; n < capacity; ++n)
        if (read64(record((cursor_ + n) % capacity) + 32) <= now_ns) { room = true; break; }
    if (!room) return LocalReplayResult::RESOURCE_LIMIT;
    // An expired row can be removed on commit to free its own probe slot.
    if (insertion(digest) == index_capacity && existing == index_capacity)
        return LocalReplayResult::RESOURCE_LIMIT;
    return LocalReplayResult::ADMITTED;
}

LocalReplayResult LocalReplayGuard::admit(const LocalReplayIdentity& identity, uint64_t expiry_ns, uint64_t now_ns) {
    if (!ready_ || now_ns == 0 || now_ns < last_now_) { ready_ = false; return LocalReplayResult::UNAVAILABLE; }
    last_now_ = now_ns;
    const auto preflight = inspect(identity, expiry_ns, now_ns);
    if (preflight != LocalReplayResult::ADMITTED) return preflight;
    const auto digest = identity_hash(identity);
    const size_t existing = find(digest);
    size_t victim = capacity;
    for (size_t n = 0; n < capacity; ++n) {
        const size_t candidate = (cursor_ + n) % capacity;
        if (read64(record(candidate) + 32) <= now_ns) { victim = candidate; break; }
    }
    if (victim == capacity) return LocalReplayResult::RESOURCE_LIMIT;
    std::array<uint8_t, 32> old_digest{};
    std::copy_n(record(victim), old_digest.size(), old_digest.begin());
    erase(old_digest, victim);
    if (existing != index_capacity) index_[existing] = tombstone;
    const size_t position = insertion(digest);
    if (position == index_capacity) return LocalReplayResult::RESOURCE_LIMIT;
    std::array<uint8_t, record_bytes> entry{};
    std::copy(digest.begin(), digest.end(), entry.begin());
    write64(entry.data() + 32, expiry_ns);
    const auto checksum = hash(entry.data(), 40);
    std::copy(checksum.begin(), checksum.end(), entry.begin() + 40);
    std::memcpy(record(victim), entry.data(), entry.size());
    // Complete the shared kernel-backed record before the caller can mutate
    // the graph or emit a proposal. Crash midway -> startup checksum refusal.
    std::atomic_thread_fence(std::memory_order_seq_cst);
    index_[position] = static_cast<uint32_t>(victim + 1);
    cursor_ = (victim + 1) % capacity;
    return LocalReplayResult::ADMITTED;
}
} // namespace kargus::assess
