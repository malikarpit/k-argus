// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <sched.h>
#endif

#if defined(__APPLE__)
#include <mach/mach_time.h>
#include <mach/mach_init.h>
#include <mach/thread_policy.h>
#include <mach/thread_act.h>
#endif

#if defined(__x86_64__) || defined(_M_X64)
#include <immintrin.h>
#define CPU_RELAX() _mm_pause()
#elif defined(__aarch64__) || defined(__arm__)
#define CPU_RELAX() __asm__ volatile("yield")
#else
#include <sched.h>
#define CPU_RELAX() sched_yield()
#endif

extern char **environ;

#define MAX_SAMPLES 100000u
#if defined(__linux__)
#define NUM_WORKERS 4
#else
#define NUM_WORKERS 16
#endif
#define STACK_SIZE (64 * 1024)
#define PID_HASH_SIZE 262144u

struct spawn_record {
    uint64_t index;
    pid_t pid;
    uint64_t scheduled_ns;
    uint64_t actual_ns;
    uint64_t returned_ns;
    int error;
};

struct exit_record {
    pid_t pid;
    int code;
    uint64_t reaped_ns;
};

struct pending_exit {
    pid_t pid;
    int status;
    uint64_t reaped_ns;
};

static struct spawn_record g_spawns[MAX_SAMPLES];
static struct exit_record g_exits[MAX_SAMPLES];
static struct pending_exit g_pending_exits[MAX_SAMPLES];
static uint32_t g_num_pending = 0;

static _Atomic pid_t g_spawned_pids[PID_HASH_SIZE];

static atomic_uint_fast64_t g_next_task = 0;
static atomic_uint_fast64_t g_spawned_count = 0;
static atomic_uint_fast64_t g_failed_spawn_count = 0;
static atomic_uint_fast64_t g_exited_count = 0;
static volatile int g_done = 0;

static const char *g_child_bin = NULL;
static uint64_t g_rate = 1000;
static uint64_t g_total = 3000;
static uint64_t g_start_ns = 0;
static _Atomic int g_ready_workers = 0;
static _Atomic int g_start_ns_ready = 0;
static posix_spawnattr_t g_spawnattr;

#if defined(__APPLE__)
static mach_timebase_info_data_t g_tb;
static uint64_t g_start_mach = 0;
static uint64_t g_rate_ticks = 0;
#endif

static inline uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(2);
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static inline uint32_t hash_pid(pid_t pid) {
    uint32_t x = (uint32_t)pid;
    x = ((x >> 16) ^ x) * 0x45d9f3b;
    x = ((x >> 16) ^ x) * 0x45d9f3b;
    x = (x >> 16) ^ x;
    return x & (PID_HASH_SIZE - 1);
}

static void register_spawned_pid(pid_t pid) {
    if (pid <= 0) return;
    const uint32_t mask = PID_HASH_SIZE - 1;
    uint32_t slot = hash_pid(pid);
    while (1) {
        pid_t expected = 0;
        if (atomic_compare_exchange_strong_explicit(&g_spawned_pids[slot],
                                                   &expected, pid,
                                                   memory_order_release,
                                                   memory_order_relaxed)) {
            return;
        }
        if (expected == pid) {
            return;
        }
        slot = (slot + 1) & mask;
    }
}

static int is_spawned_pid(pid_t pid) {
    if (pid <= 0) return 0;
    const uint32_t mask = PID_HASH_SIZE - 1;
    uint32_t slot = hash_pid(pid);
    while (1) {
        pid_t cur = atomic_load_explicit(&g_spawned_pids[slot], memory_order_acquire);
        if (cur == 0) {
            return 0;
        }
        if (cur == pid) {
            return 1;
        }
        slot = (slot + 1) & mask;
    }
}

static void *worker_thread(void *arg) {
    uintptr_t worker_id = (uintptr_t)arg;
    (void)worker_id;
    char *child_argv[] = {(char *)g_child_bin, NULL};

#if defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    thread_time_constraint_policy_data_t policy;
    policy.period = (uint32_t)g_rate_ticks;
    policy.computation = (uint32_t)(g_rate_ticks / 2);
    policy.constraint = (uint32_t)g_rate_ticks;
    policy.preemptible = 1;
    thread_policy_set(mach_thread_self(), THREAD_TIME_CONSTRAINT_POLICY,
                      (thread_policy_t)&policy, THREAD_TIME_CONSTRAINT_POLICY_COUNT);
#elif defined(__linux__)
    // Real-Time SCHED_FIFO scheduling for sub-millisecond precision
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = 50;
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) != 0) {
        (void)pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    }

#if defined(PR_SET_TIMERSLACK)
    (void)prctl(PR_SET_TIMERSLACK, 1);
#endif

    // Pin worker thread to its dedicated CPU core
    long num_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (num_cpus > 0) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET((int)(worker_id % num_cpus), &cpuset);
        (void)pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
    }
#endif

    atomic_fetch_add_explicit(&g_ready_workers, 1, memory_order_release);
    while (atomic_load_explicit(&g_start_ns_ready, memory_order_acquire) == 0) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }

    while (1) {
        uint64_t i = atomic_fetch_add_explicit(&g_next_task, 1, memory_order_relaxed);
        if (i >= g_total) {
            break;
        }

        uint64_t scheduled_ns = g_start_ns + i * 1000000000ULL / g_rate;
        uint64_t actual_ns = 0;

#if defined(__APPLE__)
        uint64_t sched_mach = g_start_mach + i * g_rate_ticks;
        uint64_t cur_mach = mach_absolute_time();
        if (cur_mach < sched_mach) {
            mach_wait_until(sched_mach);
        }
        uint64_t actual_mach = mach_absolute_time();
        int64_t diff_ticks = (int64_t)actual_mach - (int64_t)sched_mach;
        actual_ns = scheduled_ns + ((diff_ticks > 0) ? ((uint64_t)diff_ticks * g_tb.numer / g_tb.denom) : 0);
#else
        uint64_t cur_ns = now_ns();
        if (cur_ns < scheduled_ns) {
            struct timespec deadline = {
                (time_t)(scheduled_ns / 1000000000ULL),
                (long)(scheduled_ns % 1000000000ULL)
            };
            int sleep_err;
            do {
                sleep_err = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
            } while (sleep_err == EINTR);
        }
        actual_ns = now_ns();
#endif

        pid_t child = 0;
        int err = posix_spawn(&child, g_child_bin, NULL, &g_spawnattr, child_argv, environ);
        const uint64_t returned_ns = now_ns();

        if (err == 0) {
            register_spawned_pid(child);
            atomic_fetch_add_explicit(&g_spawned_count, 1, memory_order_release);
        } else {
            atomic_fetch_add_explicit(&g_failed_spawn_count, 1, memory_order_release);
        }

        g_spawns[i].index = i;
        g_spawns[i].pid = (err == 0) ? child : 0;
        g_spawns[i].scheduled_ns = scheduled_ns;
        g_spawns[i].actual_ns = actual_ns;
        g_spawns[i].returned_ns = (returned_ns >= actual_ns) ? returned_ns : actual_ns;
        g_spawns[i].error = err;
    }
    return NULL;
}

static void *reaper_thread(void *arg) {
    uint64_t total = *(uint64_t *)arg;

#if defined(__linux__)
    struct sched_param sp_reap;
    memset(&sp_reap, 0, sizeof(sp_reap));
    sp_reap.sched_priority = 40;
    if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp_reap) != 0) {
        (void)pthread_setschedparam(pthread_self(), SCHED_RR, &sp_reap);
    }
#endif

    uint64_t last_spawned_checked = 0;

    while (1) {
        uint64_t spawned = atomic_load_explicit(&g_spawned_count, memory_order_acquire);
        uint64_t failed = atomic_load_explicit(&g_failed_spawn_count, memory_order_acquire);
        uint64_t exited = atomic_load_explicit(&g_exited_count, memory_order_acquire);

        // Check pending exits if new spawns have been recorded
        if (g_num_pending > 0 && (spawned > last_spawned_checked || g_done || (spawned + failed >= total))) {
            for (uint32_t p = 0; p < g_num_pending; ) {
                if (is_spawned_pid(g_pending_exits[p].pid)) {
                    uint64_t idx = atomic_fetch_add_explicit(&g_exited_count, 1, memory_order_relaxed);
                    if (idx < MAX_SAMPLES) {
                        const int code = WIFEXITED(g_pending_exits[p].status) ?
                                         WEXITSTATUS(g_pending_exits[p].status) :
                                         128 + WTERMSIG(g_pending_exits[p].status);
                        g_exits[idx].pid = g_pending_exits[p].pid;
                        g_exits[idx].code = code;
                        g_exits[idx].reaped_ns = g_pending_exits[p].reaped_ns;
                    }
                    g_pending_exits[p] = g_pending_exits[g_num_pending - 1];
                    g_num_pending--;
                    exited = atomic_load_explicit(&g_exited_count, memory_order_acquire);
                } else {
                    p++;
                }
            }
            last_spawned_checked = spawned;

            // If all workers are completely done, any remaining pending PIDs are glibc ghost exits: drop them!
            if (g_done || (spawned + failed >= total)) {
                g_num_pending = 0;
            }
        }

        // Termination condition:
        // All tasks dispatched (or workers joined) AND all legitimately spawned children reaped.
        if ((g_done || (spawned + failed >= total)) && (exited >= spawned)) {
            break;
        }

        int status = 0;
        pid_t pid = waitpid(-1, &status, 0);
        if (pid <= 0) {
            if (pid < 0 && errno == EINTR) continue;
            if (pid < 0 && errno == ECHILD) {
                if (g_done || (atomic_load_explicit(&g_spawned_count, memory_order_acquire) +
                               atomic_load_explicit(&g_failed_spawn_count, memory_order_acquire) >= total)) {
                    if (atomic_load_explicit(&g_exited_count, memory_order_acquire) >=
                        atomic_load_explicit(&g_spawned_count, memory_order_acquire)) {
                        break;
                    }
                    if (g_done) {
                        break;
                    }
                }
                struct timespec req = {0, 100000}; // 100 us
                nanosleep(&req, NULL);
                continue;
            }
            break;
        }

        const uint64_t reaped_time = now_ns();
        int legitimate = is_spawned_pid(pid);
        if (!legitimate && !(g_done || (spawned + failed >= total))) {
            for (int spin = 0; spin < 50; ++spin) {
                CPU_RELAX();
                if (is_spawned_pid(pid)) {
                    legitimate = 1;
                    break;
                }
            }
        }

        if (legitimate) {
            uint64_t idx = atomic_fetch_add_explicit(&g_exited_count, 1, memory_order_relaxed);
            if (idx < MAX_SAMPLES) {
                const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
                g_exits[idx].pid = pid;
                g_exits[idx].code = code;
                g_exits[idx].reaped_ns = reaped_time;
            }
        } else {
            // Unregistered exit: if workers are still running, buffer it in pending
            if (!(g_done || (spawned + failed >= total))) {
                if (g_num_pending < MAX_SAMPLES) {
                    g_pending_exits[g_num_pending].pid = pid;
                    g_pending_exits[g_num_pending].status = status;
                    g_pending_exits[g_num_pending].reaped_ns = reaped_time;
                    g_num_pending++;
                }
            }
            // If all workers are finished, this was a glibc failure helper clone: silently drop.
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: calibrated_pacer CHILD RATE COUNT LEDGER\n");
        return 2;
    }
    g_child_bin = argv[1];
    const uint64_t rate = strtoull(argv[2], NULL, 10);
    const uint64_t total = strtoull(argv[3], NULL, 10);
    const char *ledger_path = argv[4];

    if (!rate || rate > 100000 || !total || total > MAX_SAMPLES) {
        fprintf(stderr, "invalid rate or count\n");
        return 2;
    }

    g_rate = rate;
    g_total = total;

#if defined(__linux__) && defined(PR_SET_TIMERSLACK)
    prctl(PR_SET_TIMERSLACK, 1);
#endif

    posix_spawnattr_init(&g_spawnattr);
#if defined(POSIX_SPAWN_USEVFORK)
    short spawn_flags = POSIX_SPAWN_USEVFORK;
#else
    short spawn_flags = 0;
#endif

#if defined(__linux__) && defined(POSIX_SPAWN_SETSCHEDPARAM) && defined(POSIX_SPAWN_SETSCHEDULER)
    struct sched_param child_sp;
    memset(&child_sp, 0, sizeof(child_sp));
    child_sp.sched_priority = 0;
    posix_spawnattr_setschedparam(&g_spawnattr, &child_sp);
    posix_spawnattr_setschedpolicy(&g_spawnattr, SCHED_OTHER);
    spawn_flags |= POSIX_SPAWN_SETSCHEDPARAM | POSIX_SPAWN_SETSCHEDULER;
#endif
    posix_spawnattr_setflags(&g_spawnattr, spawn_flags);

    pthread_attr_t tattr;
    pthread_attr_init(&tattr);
    pthread_attr_setstacksize(&tattr, STACK_SIZE);

    pthread_t reaper;
    uint64_t total_to_reap = total;
    if (pthread_create(&reaper, &tattr, reaper_thread, &total_to_reap) != 0) {
        perror("pthread_create reaper");
        return 2;
    }

#if defined(__APPLE__)
    mach_timebase_info(&g_tb);
    g_rate_ticks = (1000000000ULL / g_rate) * g_tb.denom / g_tb.numer;
#endif

    pthread_t workers[NUM_WORKERS];
    for (int w = 0; w < NUM_WORKERS; ++w) {
        if (pthread_create(&workers[w], &tattr, worker_thread, (void *)(uintptr_t)w) != 0) {
            perror("pthread_create worker");
            return 2;
        }
    }

    // Wait until all worker threads are created, pinned, and waiting
    while (atomic_load_explicit(&g_ready_workers, memory_order_acquire) < NUM_WORKERS) {
        struct timespec ts = {0, 1000000};
        nanosleep(&ts, NULL);
    }

    // Anchor monotonic start timestamp exactly 100 ms in the future for all active workers
    g_start_ns = now_ns() + 100000000ULL;
#if defined(__APPLE__)
    g_start_mach = mach_absolute_time() + (100000000ULL * g_tb.denom / g_tb.numer);
#endif
    atomic_store_explicit(&g_start_ns_ready, 1, memory_order_release);

    for (int w = 0; w < NUM_WORKERS; ++w) {
        pthread_join(workers[w], NULL);
    }
    g_done = 1;
    pthread_join(reaper, NULL);

    pthread_attr_destroy(&tattr);
    posix_spawnattr_destroy(&g_spawnattr);

    // Synchronously write in-memory ledger records to disk after pacing completes
    int fd = open(ledger_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        perror("open ledger");
        return 2;
    }
    FILE *ledger = fdopen(fd, "w");
    if (!ledger) {
        close(fd);
        return 2;
    }

    // Emit 'S' records in strict monotonic task index order 0..total-1
    for (uint64_t i = 0; i < total; ++i) {
        const struct spawn_record *s = &g_spawns[i];
        fprintf(ledger, "S,%" PRIu64 ",%ld,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%d\n",
                s->index, (long)s->pid, s->scheduled_ns, s->actual_ns, s->returned_ns, s->error);
    }

    uint64_t exited = (uint64_t)atomic_load(&g_exited_count);
    for (uint64_t i = 0; i < exited; ++i) {
        const struct exit_record *e = &g_exits[i];
        fprintf(ledger, "E,%ld,%d,%" PRIu64 "\n", (long)e->pid, e->code, e->reaped_ns);
    }
    fclose(ledger);

    uint64_t spawned = (uint64_t)atomic_load(&g_spawned_count);
    uint64_t failed = (uint64_t)atomic_load(&g_failed_spawn_count);
    printf("{\"requested\":%" PRIu64 ",\"spawned\":%" PRIu64 ",\"exited\":%" PRIu64 ",\"failed\":%" PRIu64 ",\"start_ns\":%" PRIu64 ",\"finished_ns\":%" PRIu64 "}\n",
           total, spawned, exited, failed, g_start_ns, now_ns());

    return (spawned == total && exited == total && failed == 0) ? 0 : 1;
}
