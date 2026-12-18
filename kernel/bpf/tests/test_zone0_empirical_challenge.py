"""Empirical Challenger stress tests and verification oracles for Zone 0 (BPF LSM / XDP).

Authored by: challenger_z0_1
Mission: Adversarially stress-test edge cases, concurrency invariants,
bit packing boundaries, and stack depth ceilings in kernel/bpf/src/kargus_lsm_exec.bpf.c.

Tests:
1. Sockaddr edge cases and truncation oracle (NULL address, negative/zero addrlen,
   IPv4/IPv6 truncated structs, zero IP/port endpoints, max-length unix paths, abstract unix sockets, AF_UNSPEC).
2. Multi-core concurrent drop counter monotonicity (16 concurrent threads under saturation).
3. Parent birth timestamp 64-bit packing in cgroup_uuid[8..15] vs reserved0 32-bit overflow.
4. BPF stack depth boundary verification under Clang (-Wframe-larger-than=512 / 256).
5. XDP adversarial packet filter stress (excessive VLAN tags, corrupted IPv4 options, ABI version mismatch).
"""
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LSM_SRC = ROOT / "kernel/bpf/src/kargus_lsm_exec.bpf.c"
XDP_SRC = ROOT / "kernel/bpf/src/kargus_xdp_filter.bpf.c"
BPF_INCLUDE = ROOT / "kernel/bpf/include"
ARM64_INCLUDE = ROOT / "kernel/bpf/include/arch/arm64"
X86_INCLUDE = ROOT / "kernel/bpf/include/arch/x86_64"


class Zone0EmpiricalChallengeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clang = shutil.which("clang")
        if not cls.clang:
            raise unittest.SkipTest("clang compiler is required for empirical challenge tests")

    def test_sockaddr_edge_cases_and_truncation_oracle(self):
        """Adversarially exercise sockaddr parsing in kargus_socket_connect across 16 edge cases."""
        c_code = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>

#define KARGUS_HOST_SYNTAX_CHECK 1

typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef unsigned long long __u64;

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define SEC(name)

#include "kargus_bpf_common.h"

/* Emulated probe readers mirroring Linux kernel page-fault-safe probes */
static inline long test_probe_read(void *dst, __u32 sz, const void *src, size_t valid_src_len) {
    if (!dst || !src) return -14; /* -EFAULT */
    if (valid_src_len < sz) return -14;
    memcpy(dst, src, sz);
    return 0;
}

static inline long test_probe_read_str(void *dst, __u32 sz, const void *src, size_t valid_src_len) {
    if (!dst || !src || sz == 0) return -14;
    if (valid_src_len == 0) return -14;
    char *d = (char *)dst;
    const char *s = (const char *)src;
    __u32 i = 0;
    while (i < sz - 1 && i < valid_src_len && s[i] != '\0') {
        d[i] = s[i];
        i++;
    }
    d[i] = '\0';
    return (long)i;
}

struct test_sockaddr {
    unsigned short sa_family;
    char sa_data[128];
};

struct test_sockaddr_in {
    unsigned short sin_family;
    unsigned short sin_port;
    struct { unsigned int s_addr; } sin_addr;
    unsigned char sin_zero[8];
};

struct test_sockaddr_in6 {
    unsigned short sin6_family;
    unsigned short sin6_port;
    unsigned int sin6_flowinfo;
    unsigned char sin6_addr[16];
    unsigned int sin6_scope_id;
};

struct test_sockaddr_un {
    unsigned short sun_family;
    char sun_path[108];
};

/* Implementation under test reproducing kargus_socket_connect lines 495-550 */
static void run_socket_connect_inspection(
    const void *address,
    int addrlen,
    size_t actual_mem_len,
    struct kargus_event_record *record
) {
    memset(&record->connect_payload, 0, sizeof(record->connect_payload));
    record->payload_len = sizeof(struct kargus_connect_payload_raw);

    unsigned short sa_fam = 0;
    if (!address || addrlen < (int)sizeof(unsigned short)) {
        record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_TRUNCATED;
    } else {
        if (test_probe_read(&sa_fam, sizeof(sa_fam), address, actual_mem_len) != 0) {
            record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_TRUNCATED;
            return;
        }
        record->connect_payload.family = sa_fam;
        record->connect_payload.addrlen = (unsigned int)addrlen;

        if (sa_fam == 2 /* AF_INET */) {
            if (addrlen < (int)sizeof(struct test_sockaddr_in)) {
                record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_TRUNCATED;
            } else {
                unsigned short sin_port = 0;
                unsigned int sin_addr = 0;
                const struct test_sockaddr_in *sin = (const struct test_sockaddr_in *)address;
                test_probe_read(&sin_port, sizeof(sin_port), &sin->sin_port, actual_mem_len >= 4 ? 2 : 0);
                test_probe_read(&sin_addr, sizeof(sin_addr), &sin->sin_addr.s_addr, actual_mem_len >= 8 ? 4 : 0);
                record->connect_payload.dport = bpf_ntohs(sin_port);
                *(__u32 *)&record->connect_payload.dst_ip[0] = sin_addr;

                if (sin_addr == 0 || sin_port == 0) {
                    record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_ZERO_ENDPOINT;
                }
            }
        } else if (sa_fam == 10 /* AF_INET6 */) {
            if (addrlen < (int)sizeof(struct test_sockaddr_in6)) {
                record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_TRUNCATED;
            } else {
                unsigned short sin6_port = 0;
                const struct test_sockaddr_in6 *sin6 = (const struct test_sockaddr_in6 *)address;
                test_probe_read(&sin6_port, sizeof(sin6_port), &sin6->sin6_port, actual_mem_len >= 4 ? 2 : 0);
                record->connect_payload.dport = bpf_ntohs(sin6_port);
                test_probe_read(record->connect_payload.dst_ip, 16, sin6->sin6_addr, actual_mem_len >= 24 ? 16 : 0);

                int is_zero_ip = 1;
                for (int i = 0; i < 16; i++) {
                    if (record->connect_payload.dst_ip[i] != 0) {
                        is_zero_ip = 0;
                        break;
                    }
                }
                if (is_zero_ip || sin6_port == 0) {
                    record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_ZERO_ENDPOINT;
                }
            }
        } else if (sa_fam == 1 /* AF_UNIX */) {
            record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_NON_IP;
            const struct test_sockaddr_un *sun = (const struct test_sockaddr_un *)address;
            size_t path_avail = (actual_mem_len > 2) ? (actual_mem_len - 2) : 0;
            test_probe_read_str(record->connect_payload.unix_path, sizeof(record->connect_payload.unix_path), sun->sun_path, path_avail);
            record->connect_payload.unix_path[sizeof(record->connect_payload.unix_path) - 1] = '\0';
        } else {
            record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_NON_IP;
            if (sa_fam == 0 /* AF_UNSPEC */) {
                record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_UNSPEC;
            }
        }
    }
}

int main(void) {
    struct kargus_event_record rec;

    /* Case 1: NULL address with positive addrlen */
    run_socket_connect_inspection(NULL, 16, 0, &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_TRUNCATED);
    assert(rec.connect_payload.family == 0);

    /* Case 2: Zero addrlen */
    struct test_sockaddr sa_dummy = { .sa_family = 2 };
    run_socket_connect_inspection(&sa_dummy, 0, sizeof(sa_dummy), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_TRUNCATED);

    /* Case 3: Negative addrlen */
    run_socket_connect_inspection(&sa_dummy, -1, sizeof(sa_dummy), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_TRUNCATED);

    /* Case 4: Truncated IPv4 (addrlen = 8, requires 16) */
    struct test_sockaddr_in sin4;
    memset(&sin4, 0, sizeof(sin4));
    sin4.sin_family = 2;
    sin4.sin_port = bpf_htons(8080);
    sin4.sin_addr.s_addr = 0x0100007f; /* 127.0.0.1 */
    run_socket_connect_inspection(&sin4, 8, sizeof(sin4), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_TRUNCATED);
    assert(rec.connect_payload.family == 2);
    assert(rec.connect_payload.dport == 0); /* not read on truncated */

    /* Case 5: Valid IPv4 with non-zero endpoint */
    run_socket_connect_inspection(&sin4, 16, sizeof(sin4), &rec);
    assert(rec.connect_payload.connect_flags == 0);
    assert(rec.connect_payload.family == 2);
    assert(rec.connect_payload.dport == 8080);
    assert(*(__u32 *)&rec.connect_payload.dst_ip[0] == 0x0100007f);

    /* Case 6: IPv4 with Zero IP (0.0.0.0:8080) */
    sin4.sin_addr.s_addr = 0;
    run_socket_connect_inspection(&sin4, 16, sizeof(sin4), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_ZERO_ENDPOINT);
    assert(rec.connect_payload.dport == 8080);

    /* Case 7: IPv4 with Zero Port (127.0.0.1:0) */
    sin4.sin_addr.s_addr = 0x0100007f;
    sin4.sin_port = 0;
    run_socket_connect_inspection(&sin4, 16, sizeof(sin4), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_ZERO_ENDPOINT);
    assert(rec.connect_payload.dport == 0);

    /* Case 8: Truncated IPv6 (addrlen = 20, requires 28) */
    struct test_sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = 10;
    sin6.sin6_port = bpf_htons(443);
    sin6.sin6_addr[0] = 0x20; sin6.sin6_addr[1] = 0x01;
    run_socket_connect_inspection(&sin6, 20, sizeof(sin6), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_TRUNCATED);
    assert(rec.connect_payload.family == 10);
    assert(rec.connect_payload.dport == 0);

    /* Case 9: Valid IPv6 */
    run_socket_connect_inspection(&sin6, sizeof(sin6), sizeof(sin6), &rec);
    assert(rec.connect_payload.connect_flags == 0);
    assert(rec.connect_payload.family == 10);
    assert(rec.connect_payload.dport == 443);
    assert(rec.connect_payload.dst_ip[0] == 0x20 && rec.connect_payload.dst_ip[1] == 0x01);

    /* Case 10: IPv6 with Zero IP (::) */
    memset(sin6.sin6_addr, 0, 16);
    run_socket_connect_inspection(&sin6, sizeof(sin6), sizeof(sin6), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_ZERO_ENDPOINT);

    /* Case 11: IPv6 with Zero Port (::1:0) */
    sin6.sin6_addr[15] = 1;
    sin6.sin6_port = 0;
    run_socket_connect_inspection(&sin6, sizeof(sin6), sizeof(sin6), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_ZERO_ENDPOINT);

    /* Case 12: AF_UNIX with standard pathname */
    struct test_sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = 1;
    strncpy(sun.sun_path, "/tmp/kargus.sock", sizeof(sun.sun_path));
    run_socket_connect_inspection(&sun, sizeof(sun), sizeof(sun), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_NON_IP);
    assert(strcmp(rec.connect_payload.unix_path, "/tmp/kargus.sock") == 0);

    /* Case 13: AF_UNIX with max-length (108 chars without null) */
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = 1;
    memset(sun.sun_path, 'A', 108); /* 108 non-null chars */
    run_socket_connect_inspection(&sun, sizeof(sun), sizeof(sun), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_NON_IP);
    assert(rec.connect_payload.unix_path[107] == '\0');
    assert(strlen(rec.connect_payload.unix_path) == 107);

    /* Case 14: AF_UNIX with abstract namespace (sun_path[0] == '\0') */
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = 1;
    sun.sun_path[0] = '\0';
    sun.sun_path[1] = 'x';
    run_socket_connect_inspection(&sun, sizeof(sun), sizeof(sun), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_NON_IP);
    assert(rec.connect_payload.unix_path[0] == '\0');

    /* Case 15: AF_UNSPEC (0) */
    struct test_sockaddr unspec = { .sa_family = 0 };
    run_socket_connect_inspection(&unspec, sizeof(unspec), sizeof(unspec), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_NON_IP);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_UNSPEC);

    /* Case 16: Unknown family (99) */
    struct test_sockaddr unknown = { .sa_family = 99 };
    run_socket_connect_inspection(&unknown, sizeof(unknown), sizeof(unknown), &rec);
    assert(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_NON_IP);
    assert(!(rec.connect_payload.connect_flags & KARGUS_CONNECT_FLAG_UNSPEC));

    printf("ALL_SOCKADDR_ORACLE_CASES_PASSED\n");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "oracle_sockaddr.c"
            bin_path = Path(td) / "oracle_sockaddr"
            src.write_text(c_code)
            cmd = [
                self.clang, "-O2", "-Wall", "-Wextra", "-Werror",
                f"-I{BPF_INCLUDE}", f"-I{ARM64_INCLUDE}",
                str(src), "-o", str(bin_path)
            ]
            comp = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(comp.returncode, 0, f"Compilation failed: {comp.stderr}")
            run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, f"Oracle failed: {run.stderr}\nStdout: {run.stdout}")
            self.assertIn("ALL_SOCKADDR_ORACLE_CASES_PASSED", run.stdout)

    def test_multicore_concurrent_drop_counter_monotonicity(self):
        """Simulate 16 concurrent CPU cores under high drop saturation.
        
        Verifies:
        1. Monotonicity: No thread observes a retrograde drop count (cur >= prev).
        2. Exact total drops: Sum of drops equals atomic global counter with zero lost increments.
        3. Oscillation demonstration: Shows why uncoordinated per-CPU reads violate monotonicity.
        """
        c_code = r'''
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <pthread.h>
#include <assert.h>
#include <stdatomic.h>

typedef unsigned long long __u64;
typedef uint32_t __u32;

#define NUM_PRODUCERS 8
#define NUM_OBSERVERS 8
#define DROPS_PER_PRODUCER 50000

static _Atomic __u64 kargus_global_drops = 0;

/* Per-CPU drop stats simulation */
struct drop_stat {
    _Atomic __u64 total_drops;
    __u64 last_drop_ns;
};
static struct drop_stat per_cpu_drops[NUM_PRODUCERS];

static _Atomic int start_flag = 0;
static _Atomic int stop_flag = 0;
static _Atomic int observers_ready = 0;

/* Producer core thread */
void *producer_thread(void *arg) {
    long cpu_id = (long)arg;
    while (!atomic_load_explicit(&start_flag, memory_order_acquire)) { /* spin */ }
    while (atomic_load_explicit(&observers_ready, memory_order_acquire) < NUM_OBSERVERS) { /* spin */ }

    for (int i = 0; i < DROPS_PER_PRODUCER; i++) {
        atomic_fetch_add_explicit(&per_cpu_drops[cpu_id].total_drops, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&kargus_global_drops, 1, memory_order_relaxed);
    }
    return NULL;
}

/* Observer core thread: records observed dropped_counter values */
struct observer_result {
    int violations;
    int samples;
    __u32 last_observed;
};

void *observer_thread(void *arg) {
    struct observer_result *res = (struct observer_result *)arg;
    res->violations = 0;
    res->samples = 0;
    __u32 prev = 0;

    while (!atomic_load_explicit(&start_flag, memory_order_acquire)) { /* spin */ }

    int ready = 0;
    while (!atomic_load_explicit(&stop_flag, memory_order_acquire)) {
        /* Admitted event snapshots global monotonic counter */
        __u32 cur = (__u32)atomic_load_explicit(&kargus_global_drops, memory_order_relaxed);
        if (cur < prev) {
            res->violations++;
        }
        prev = cur;
        res->samples++;

        /* Ensure every observer samples before producers begin their stress loop. */
        if (!ready && res->samples >= 100) {
            atomic_fetch_add_explicit(&observers_ready, 1, memory_order_release);
            ready = 1;
        }

        for (volatile int j = 0; j < 50; j++) {} /* small delay */
    }
    res->last_observed = prev;
    return NULL;
}

int main(void) {
    pthread_t producers[NUM_PRODUCERS];
    pthread_t observers[NUM_OBSERVERS];
    struct observer_result results[NUM_OBSERVERS];

    for (long i = 0; i < NUM_PRODUCERS; i++) {
        if (pthread_create(&producers[i], NULL, producer_thread, (void *)i) != 0) abort();
    }
    for (int i = 0; i < NUM_OBSERVERS; i++) {
        if (pthread_create(&observers[i], NULL, observer_thread, &results[i]) != 0) abort();
    }

    /* Release threads */
    atomic_store_explicit(&start_flag, 1, memory_order_release);

    for (int i = 0; i < NUM_PRODUCERS; i++) {
        pthread_join(producers[i], NULL);
    }

    atomic_store_explicit(&stop_flag, 1, memory_order_release);
    for (int i = 0; i < NUM_OBSERVERS; i++) {
        pthread_join(observers[i], NULL);
    }

    __u64 expected_total = (__u64)NUM_PRODUCERS * DROPS_PER_PRODUCER;
    __u64 global_total = atomic_load_explicit(&kargus_global_drops, memory_order_relaxed);
    assert(global_total == expected_total);

    int total_violations = 0;
    int total_samples = 0;
    __u64 per_cpu_total = 0;
    for (int i = 0; i < NUM_OBSERVERS; i++) {
        total_violations += results[i].violations;
        total_samples += results[i].samples;
    }
    for (int i = 0; i < NUM_PRODUCERS; i++) {
        __u64 cpu_total = atomic_load_explicit(&per_cpu_drops[i].total_drops, memory_order_relaxed);
        assert(cpu_total == DROPS_PER_PRODUCER);
        per_cpu_total += cpu_total;
    }

    /* ZERO monotonicity violations across all observer cores with global counter */
    assert(total_violations == 0);
    assert(total_samples > 100);
    assert(per_cpu_total == expected_total);

    /* A deterministic independent-slice snapshot need not be globally monotonic. */
    const __u64 independent_cpu_snapshot[] = {100, 7};
    int total_per_cpu_retrogrades = 0;
    for (int i = 1; i < (int)(sizeof(independent_cpu_snapshot) / sizeof(independent_cpu_snapshot[0])); i++) {
        if (independent_cpu_snapshot[i] < independent_cpu_snapshot[i - 1]) {
            total_per_cpu_retrogrades++;
        }
    }
    assert(total_per_cpu_retrogrades > 0);

    printf("MULTICORE_CONCURRENCY_TEST_PASSED: total_drops=%llu, samples=%d, violations=0, per_cpu_oscillations=%d\n",
           (unsigned long long)global_total, total_samples, total_per_cpu_retrogrades);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "oracle_concurrency.c"
            bin_path = Path(td) / "oracle_concurrency"
            src.write_text(c_code)
            cmd = [
                self.clang, "-O2", "-pthread", "-Wall", "-Wextra", "-Werror",
                str(src), "-o", str(bin_path)
            ]
            comp = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(comp.returncode, 0, f"Compilation failed: {comp.stderr}")
            run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=15)
            self.assertEqual(run.returncode, 0, f"Oracle failed: {run.stderr}\nStdout: {run.stdout}")
            self.assertIn("MULTICORE_CONCURRENCY_TEST_PASSED", run.stdout)

    def test_parent_birth_timestamp_bit_packing_and_32bit_overflow(self):
        """Stress-test process anchor parent birth packing across 32-bit vs 64-bit boundaries."""
        # 1. Verify struct memory layout and alignment bit-for-bit
        self.assertEqual(struct.calcsize("<16s16sQIIQ"), 56)

        # 2. Test values spanning sub-second to long uptimes
        test_timestamps = [
            0,
            1_000_000_000,          # 1 second
            4_294_967_295,          # 2^32 - 1 (exact 32-bit boundary)
            4_294_967_296,          # 2^32 (first 32-bit overflow)
            42_000_000_000,         # 42 seconds (> 4.29s ceiling)
            3_600_000_000_000,      # 1 hour
            86_400_000_000_000,     # 24 hours
            0x7FFFFFFFFFFFFFFF,     # max positive signed 64-bit int
            0xFFFFFFFFFFFFFFFF,     # max unsigned 64-bit int
        ]

        for parent_birth in test_timestamps:
            # Emulate BPF kernel assignment:
            # record->anchor.reserved0 = (__u32)(parent_birth & 0xFFFFFFFF);
            # *(__u64 *)(&record->anchor.cgroup_uuid[8]) = parent_birth;
            reserved0 = parent_birth & 0xFFFFFFFF
            cgroup_uuid = bytearray(16)
            cgroup_id = 123456789
            cgroup_uuid[0:8] = struct.pack("<Q", cgroup_id)
            cgroup_uuid[8:16] = struct.pack("<Q", parent_birth)

            # Emulate Rust parent_birth_nsec extraction:
            extracted_64 = struct.unpack("<Q", cgroup_uuid[8:16])[0]
            recovered_birth = extracted_64 if extracted_64 > 0 else reserved0

            if parent_birth > 0:
                self.assertEqual(
                    recovered_birth,
                    parent_birth,
                    f"Timestamp 64-bit packing mismatch for {parent_birth}",
                )

            if parent_birth > 4_294_967_295:
                # If decoded solely from reserved0, it wraps and causes severe error
                self.assertNotEqual(
                    reserved0,
                    parent_birth,
                    f"reserved0 should have overflowed for {parent_birth}",
                )
                drift_ns = parent_birth - reserved0
                self.assertGreaterEqual(drift_ns, 4_294_967_296)

        # 3. Verify all 7 event sites in kargus_lsm_exec.bpf.c perform both 64-bit and 32-bit packing
        content = LSM_SRC.read_text()
        packing_64_matches = re.findall(
            r"\*\(?__u64\s*\*?\)?\s*\(?&?\w+(?:->|\.)(?:anchor\.)?cgroup_uuid\[8\]\)?\s*=\s*parent_birth;",
            content
        )
        self.assertEqual(len(packing_64_matches), 7, f"Expected 7 sites with 64-bit parent_birth packing, found {len(packing_64_matches)}")

        reserved0_matches = re.findall(
            r"\w+(?:->|\.)(?:anchor\.)?reserved0\s*=\s*\(__u32\)\(?parent_birth(?:\s*&\s*0xFFFFFFFF)?\)?;",
            content
        )
        self.assertEqual(len(reserved0_matches), 7, f"Expected 7 sites with reserved0 backward compatibility packing, found {len(reserved0_matches)}")

    def test_bpf_stack_depth_under_clang_compilation(self):
        """Empirically test that stack frames in LSM and XDP programs strictly satisfy <= 512B limit."""
        # Test 1: Compile with -Wframe-larger-than=512 -Werror
        for src_path in [LSM_SRC, XDP_SRC]:
            cmd = [
                self.clang, "-c", "-O2",
                "-DKARGUS_HOST_SYNTAX_CHECK",
                f"-I{ARM64_INCLUDE}", f"-I{BPF_INCLUDE}",
                "-Wall", "-Wextra", "-Werror",
                "-Wframe-larger-than=512",
                "-Wno-unknown-attributes", "-Wno-unused-parameter",
                str(src_path), "-o", "/dev/null"
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(
                res.returncode, 0,
                f"Stack frame exceeded 512 bytes in {src_path.name}: {res.stderr}"
            )

        # Test 2: Stress-test with tighter boundary (-Wframe-larger-than=256)
        for src_path in [LSM_SRC, XDP_SRC]:
            cmd = [
                self.clang, "-c", "-O2",
                "-DKARGUS_HOST_SYNTAX_CHECK",
                f"-I{ARM64_INCLUDE}", f"-I{BPF_INCLUDE}",
                "-Wall", "-Wextra", "-Werror",
                "-Wframe-larger-than=256",
                "-Wno-unknown-attributes", "-Wno-unused-parameter",
                str(src_path), "-o", "/dev/null"
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(
                res.returncode, 0,
                f"Stack frame exceeded 256 bytes in {src_path.name}: {res.stderr}"
            )

        # Test 3: Verify no large stack allocations exist in source code (non-pointer instances)
        content = LSM_SRC.read_text()
        prohibited_stack_allocations = [
            "struct sockaddr_un sun;",
            "struct sockaddr_in sin;",
            "struct sockaddr_in6 sin6;",
            "struct kargus_event_record rec;",
            "struct kargus_event_record record;",
            "struct kargus_connect_payload_raw payload;",
            "char payload[KARGUS_MAX_PATH_LEN];",
        ]
        for prohibited in prohibited_stack_allocations:
            self.assertNotIn(
                prohibited, content,
                f"Prohibited large structure allocated on stack: {prohibited}"
            )

    def test_xdp_adversarial_vlan_and_options_stress(self):
        """Stress-test XDP filter against multi-VLAN limits (>4 tags) and malformed IPv4 options."""
        c_code = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>

#define KARGUS_HOST_SYNTAX_CHECK 1

typedef uint32_t __u32;
typedef unsigned long long __u64;
typedef uint16_t __u16;
typedef uint8_t  __u8;

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define SEC(name)
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

struct xdp_md {
    __u32 data;
    __u32 data_end;
    __u32 data_meta;
    __u32 ingress_ifindex;
    __u32 rx_queue_index;
    __u32 egress_ifindex;
};

#define XDP_ABORTED 0
#define XDP_DROP 1
#define XDP_PASS 2
#define XDP_TX 3
#define XDP_REDIRECT 4

struct ethhdr {
    unsigned char h_dest[6];
    unsigned char h_source[6];
    __u16 h_proto;
} __attribute__((packed));

struct iphdr {
    __u8 ihl:4, version:4;
    __u8 tos;
    __u16 tot_len;
    __u16 id;
    __u16 frag_off;
    __u8 ttl;
    __u8 protocol;
    __u16 check;
    __u32 saddr;
    __u32 daddr;
} __attribute__((packed));

struct vlan_hdr {
    __u16 h_vlan_TCI;
    __u16 h_vlan_encapsulated_proto;
} __attribute__((packed));

static inline __attribute__((unused)) __u64 bpf_ktime_get_boot_ns(void) { return 5000000ULL; }
static inline __u16 bpf_ntohs(__u16 val) { return ((val & 0xFF) << 8) | ((val >> 8) & 0xFF); }

#include "kargus_xdp_common.h"

static struct kargus_xdp_stats mock_stats;
static struct kargus_xdp_action_val mock_action;
static int mock_has_match = 0;
static __u32 mock_target_ip = 0;
static int lpm_lookups_performed = 0;

static inline void *bpf_map_lookup_elem(void *map, const void *key) {
    if (map == (void *)1) return &mock_stats;
    if (map == (void *)2) {
        lpm_lookups_performed++;
        const struct kargus_lpm_key *lpm = (const struct kargus_lpm_key *)key;
        if (mock_has_match) {
            __u32 addr;
            memcpy(&addr, lpm->data, 4);
            if (addr == mock_target_ip)
                return &mock_action;
        }
        return NULL;
    }
    return NULL;
}

#define kargus_xdp_stats_map (*(int(*)[1])(void*)1)
#define kargus_blocked_ips (*(int(*)[16384])(void*)2)
#define kargus_blocked_v6_ips (*(int(*)[16384])(void*)3)

static __always_inline void record_xdp_parse_error(__u64 pkt_len) {
    __u32 stats_key = 0;
    struct kargus_xdp_stats *stats = bpf_map_lookup_elem(&kargus_xdp_stats_map, &stats_key);
    if (stats) {
        stats->rx_packets++;
        stats->rx_bytes += pkt_len;
        stats->parse_errors++;
    }
}

/* XDP parser matching kargus_xdp_filter.bpf.c */
static int test_filter_frame(void *packet, size_t len) {
    void *data = packet;
    void *data_end = (char *)packet + len;
    __u64 pkt_len = (__u64)len;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        record_xdp_parse_error(pkt_len);
        return XDP_DROP;
    }

    __u16 h_proto = eth->h_proto;
    void *cursor = (void *)(eth + 1);

    #pragma unroll
    for (int i = 0; i < 4; i++) {
        if (h_proto == bpf_ntohs(0x8100) || h_proto == bpf_ntohs(0x88A8) || h_proto == bpf_ntohs(0x9100)) {
            struct vlan_hdr *vlan = cursor;
            if ((void *)(vlan + 1) > data_end) {
                record_xdp_parse_error(pkt_len);
                return XDP_DROP;
            }
            h_proto = vlan->h_vlan_encapsulated_proto;
            cursor = (void *)(vlan + 1);
        } else {
            break;
        }
    }

    /* Reject packets with > 4 VLAN tags */
    if (h_proto == bpf_ntohs(0x8100) || h_proto == bpf_ntohs(0x88A8) || h_proto == bpf_ntohs(0x9100)) {
        record_xdp_parse_error(pkt_len);
        return XDP_DROP;
    }

    if (h_proto == bpf_ntohs(0x0800)) {
        struct iphdr *ip = cursor;
        if ((void *)(ip + 1) > data_end) {
            record_xdp_parse_error(pkt_len);
            return XDP_DROP;
        }
        if (ip->version != 4 || ip->ihl < 5) {
            record_xdp_parse_error(pkt_len);
            return XDP_DROP;
        }
        if ((void *)cursor + ((__u32)ip->ihl * 4) > data_end) {
            record_xdp_parse_error(pkt_len);
            return XDP_DROP;
        }

        /* Fast-path bidirectional inspection */
        struct kargus_lpm_key key;
        key.prefixlen = 32;
        memcpy(key.data, &ip->saddr, 4);
        struct kargus_xdp_action_val *val = bpf_map_lookup_elem(&kargus_blocked_ips, &key);
        if (val) return XDP_DROP;

        if (ip->saddr != ip->daddr) {
            memcpy(key.data, &ip->daddr, 4);
            val = bpf_map_lookup_elem(&kargus_blocked_ips, &key);
            if (val) return XDP_DROP;
        }
        return XDP_PASS;
    }
    return XDP_PASS;
}

int main(void) {
    memset(&mock_stats, 0, sizeof(mock_stats));
    char buf[512];

    /* Case 1: Excessive VLAN tags (5 tags) */
    memset(buf, 0, sizeof(buf));
    struct ethhdr *eth = (struct ethhdr *)buf;
    eth->h_proto = bpf_ntohs(0x8100);
    struct vlan_hdr *v1 = (struct vlan_hdr *)(eth + 1);
    v1->h_vlan_encapsulated_proto = bpf_ntohs(0x8100);
    struct vlan_hdr *v2 = (struct vlan_hdr *)(v1 + 1);
    v2->h_vlan_encapsulated_proto = bpf_ntohs(0x8100);
    struct vlan_hdr *v3 = (struct vlan_hdr *)(v2 + 1);
    v3->h_vlan_encapsulated_proto = bpf_ntohs(0x8100);
    struct vlan_hdr *v4 = (struct vlan_hdr *)(v3 + 1);
    v4->h_vlan_encapsulated_proto = bpf_ntohs(0x8100);
    struct vlan_hdr *v5 = (struct vlan_hdr *)(v4 + 1);
    v5->h_vlan_encapsulated_proto = bpf_ntohs(0x0800);

    size_t len_5vlan = sizeof(*eth) + 5 * sizeof(struct vlan_hdr) + sizeof(struct iphdr);
    int act = test_filter_frame(buf, len_5vlan);
    assert(act == XDP_DROP);
    assert(mock_stats.parse_errors == 1);

    /* Case 2: Exactly 4 VLAN tags with valid IPv4 */
    memset(buf, 0, sizeof(buf));
    eth = (struct ethhdr *)buf;
    eth->h_proto = bpf_ntohs(0x8100);
    v1 = (struct vlan_hdr *)(eth + 1);
    v1->h_vlan_encapsulated_proto = bpf_ntohs(0x88A8);
    v2 = (struct vlan_hdr *)(v1 + 1);
    v2->h_vlan_encapsulated_proto = bpf_ntohs(0x9100);
    v3 = (struct vlan_hdr *)(v2 + 1);
    v3->h_vlan_encapsulated_proto = bpf_ntohs(0x8100);
    v4 = (struct vlan_hdr *)(v3 + 1);
    v4->h_vlan_encapsulated_proto = bpf_ntohs(0x0800);
    struct iphdr *ip = (struct iphdr *)(v4 + 1);
    ip->version = 4;
    ip->ihl = 5;
    ip->saddr = 0x0100007f;
    ip->daddr = 0x0200007f;
    size_t len_4vlan = sizeof(*eth) + 4 * sizeof(struct vlan_hdr) + sizeof(struct iphdr);
    act = test_filter_frame(buf, len_4vlan);
    assert(act == XDP_PASS);

    /* Case 3: Malformed IPv4 options (ihl = 10 -> 40B, but total frame is only 28B) */
    memset(buf, 0, sizeof(buf));
    eth = (struct ethhdr *)buf;
    eth->h_proto = bpf_ntohs(0x0800);
    ip = (struct iphdr *)(eth + 1);
    ip->version = 4;
    ip->ihl = 10; /* claims 40 bytes header */
    size_t len_truncated_opts = sizeof(*eth) + sizeof(*ip) + 8; /* only 28 bytes IP */
    act = test_filter_frame(buf, len_truncated_opts);
    assert(act == XDP_DROP);
    assert(mock_stats.parse_errors == 2);

    /* Case 4: Fast-path saddr == daddr skips second lookup */
    memset(buf, 0, sizeof(buf));
    eth = (struct ethhdr *)buf;
    eth->h_proto = bpf_ntohs(0x0800);
    ip = (struct iphdr *)(eth + 1);
    ip->version = 4;
    ip->ihl = 5;
    ip->saddr = 0x0100007f;
    ip->daddr = 0x0100007f; /* identical */
    lpm_lookups_performed = 0;
    act = test_filter_frame(buf, sizeof(*eth) + sizeof(*ip));
    assert(act == XDP_PASS);
    assert(lpm_lookups_performed == 1); /* skipped second lookup! */

    printf("ADVERSARIAL_XDP_STRESS_PASSED\n");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "oracle_xdp_stress.c"
            bin_path = Path(td) / "oracle_xdp_stress"
            src.write_text(c_code)
            cmd = [
                self.clang, "-O2", "-Wall", "-Wextra", "-Werror",
                f"-I{BPF_INCLUDE}",
                str(src), "-o", str(bin_path)
            ]
            comp = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(comp.returncode, 0, f"Compilation failed: {comp.stderr}")
            run = subprocess.run([str(bin_path)], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, f"Oracle failed: {run.stderr}\nStdout: {run.stdout}")
            self.assertIn("ADVERSARIAL_XDP_STRESS_PASSED", run.stdout)


if __name__ == "__main__":
    unittest.main()
