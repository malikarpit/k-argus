/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright (c) 2026 Arpit. All rights reserved. */

#if defined(__BPF_TRACING__) || defined(__bpf__) || (defined(__linux__) && !defined(KARGUS_HOST_SYNTAX_CHECK))
#define KARGUS_BPF_HAS_CTX 1
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#else
/* Portability & Host Syntax Validation Stubs for development */
#ifndef __u32
typedef unsigned int __u32;
typedef unsigned long long __u64;
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#ifndef SEC
#if defined(__APPLE__) && !defined(__bpf__)
#define SEC(name)
#else
#define SEC(name) __attribute__((section(name), used))
#endif
#endif

#ifndef BPF_PROG
#define BPF_PROG(name, args...) name(args)
#endif

#ifndef BPF_CORE_READ
#define BPF_CORE_READ(src, a...) 0
#endif
#ifndef BPF_CORE_READ_INTO
#define BPF_CORE_READ_INTO(dst, src, a...) (0)
#endif

#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_PERCPU_ARRAY 6

#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

struct kernfs_node { unsigned long long id; };
struct cgroup_subsys_state { struct cgroup_subsys_state *parent; struct cgroup *cgroup; };
struct cgroup { struct cgroup_subsys_state self; struct kernfs_node *kn; };
struct css_set { struct cgroup *dfl_cgrp; };
struct super_block { unsigned long long s_dev; };
struct inode { unsigned long long i_ino; unsigned short i_mode; struct super_block *i_sb; };
struct path { void *dentry; void *mnt; };
struct file { struct path f_path; unsigned int f_flags; unsigned int f_mode; struct inode *f_inode; };
struct socket { void *sk; };
struct sock { unsigned short sk_protocol; };
struct sockaddr { unsigned short sa_family; };
struct in_addr { unsigned int s_addr; };
struct sockaddr_in { unsigned short sin_family; unsigned short sin_port; struct in_addr sin_addr; unsigned char sin_zero[8]; };
struct in6_addr { unsigned char s6_addr[16]; };
struct sockaddr_in6 { unsigned short sin6_family; unsigned short sin6_port; unsigned int sin6_flowinfo; struct in6_addr sin6_addr; unsigned int sin6_scope_id; };
struct sockaddr_un { unsigned short sun_family; char sun_path[108]; };
struct linux_binprm { struct file *file; const char *filename; };
struct task_struct { unsigned long long start_boottime; void *nsproxy; struct task_struct *real_parent; unsigned int tgid; struct css_set *cgroups; };

static inline __attribute__((unused)) __u64 bpf_ktime_get_ns(void) { return 0; }
static inline __attribute__((unused)) __u64 bpf_ktime_get_boot_ns(void) { return 0; }
static inline __attribute__((unused)) __u64 bpf_get_current_cgroup_id(void) { return 0; }
static inline __attribute__((unused)) __u64 bpf_get_current_pid_tgid(void) { return 0; }
static inline __attribute__((unused)) __u64 bpf_get_current_uid_gid(void) { return 0; }
static inline __attribute__((unused)) long bpf_get_current_comm(void *buf, __u32 size_of_buf) { (void)buf; (void)size_of_buf; return 0; }
static inline __attribute__((unused)) void *bpf_get_current_task(void) { return 0; }
static inline __attribute__((unused)) void *bpf_map_lookup_elem(void *map, const void *key) { (void)map; (void)key; return 0; }
static inline __attribute__((unused)) void *bpf_ringbuf_reserve(void *map, __u64 size, __u64 flags) { (void)map; (void)size; (void)flags; return 0; }
static inline __attribute__((unused)) void bpf_ringbuf_submit(void *data, __u64 flags) { (void)data; (void)flags; }
static inline __attribute__((unused)) long bpf_d_path(struct path *path, char *buf, __u32 sz) { (void)path; (void)buf; (void)sz; return 0; }
static inline __attribute__((unused)) long bpf_probe_read_kernel(void *dst, __u32 sz, const void *src) {
    if (dst && src) {
        for (__u32 i = 0; i < sz; i++) ((char *)dst)[i] = ((const char *)src)[i];
    }
    return 0;
}
static inline __attribute__((unused)) long bpf_probe_read_kernel_str(void *dst, __u32 sz, const void *src) {
    if (dst && src && sz > 0) {
        __u32 i = 0;
        const char *s = (const char *)src;
        char *d = (char *)dst;
        while (i < sz - 1 && s[i] != '\0') {
            d[i] = s[i];
            i++;
        }
        d[i] = '\0';
        return (long)i;
    }
    return 0;
}
#endif

#include "../include/kargus_bpf_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#ifndef O_WRONLY
#define O_WRONLY 00000001
#endif
#ifndef O_RDWR
#define O_RDWR   00000002
#endif
#ifndef O_CREAT
#define O_CREAT  00000100
#endif
#ifndef O_TRUNC
#define O_TRUNC  00001000
#endif
#ifndef O_APPEND
#define O_APPEND 00002000
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY 00200000
#endif

/*
 * BPF Map 1: Lock-Free Shared Memory Ring Buffer
 * Capacity: 4 MB (KARGUS_RINGBUF_SIZE)
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, KARGUS_RINGBUF_SIZE);
} kargus_events SEC(".maps");

/*
 * BPF Map 2: Fast-Path Inline Denial Hash Map
 * Key: cgroup_id (__u64)
 * Value: per-class flags and CLOCK_BOOTTIME lease deadlines.
 * Provides sub-microsecond inline denial before userspace roundtrip (ADR-0015).
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, KARGUS_MAX_DENIED_CGROUPS);
    __type(key, __u64);
    __type(value, struct kargus_lsm_policy_value);
} kargus_denied_cgroups SEC(".maps");

/*
 * BPF Map 3: Per-CPU Drop Statistics Array Map
 * Key: CPU index (__u32)
 * Value: struct kargus_drop_stats
 * Guarantees zero events are dropped silently without cross-core lock contention.
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct kargus_drop_stats);
} kargus_drops SEC(".maps");

/*
 * Global Monotonic Drop Counter (SEC-KERN-04 / INV-E06)
 * In multi-core systems, bpf_map_lookup_elem on BPF_MAP_TYPE_PERCPU_ARRAY returns
 * only the calling CPU's slice. If CPU 2 drops events and CPU 5 processes the next event,
 * snapshotting the per-CPU slice causes dropped_counter to oscillate non-monotonically.
 * kargus_global_drops accumulates drops globally across all cores via __sync_fetch_and_add
 * on the ring buffer saturation path (failure only). Admitted events snapshot this global
 * value with zero lock contention or cache bouncing on the happy path.
 */
volatile __u64 kargus_global_drops SEC(".data") = 0;

/*
 * Helper: Atomically record telemetry drop in per-CPU map and global counter
 */
static __always_inline void record_telemetry_drop(__u64 now_ns)
{
    __u32 key = 0;
    struct kargus_drop_stats *stats = (struct kargus_drop_stats *)bpf_map_lookup_elem(&kargus_drops, &key);
    if (stats) {
        stats->total_drops++;
        stats->last_drop_ns = now_ns;
    }
    __sync_fetch_and_add(&kargus_global_drops, 1);
}

/*
 * Helper: Hierarchical Cgroup Denial Lookup (CO-RE Ancestor Traversal)
 * Defeats sub-cgroup escape attacks where child processes spawn in nested sub-cgroups.
 * Unions leaf and ancestor denial bits across up to 8 CO-RE parent levels so
 * a narrower entry cannot weaken policy inherited from an ancestor.
 * Populates out_uncertainty with KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN on CO-RE read
 * failures to enable fail-closed scoped safe-hold in Zone 2/3 (R-04).
 */
static __always_inline __u32 lookup_hierarchical_denied_flags(__u32 *out_uncertainty)
{
    __u32 accumulated_flags = 0;
    __u64 leaf_cgroup_id = bpf_get_current_cgroup_id();
    __u64 now_boot_ns = bpf_ktime_get_boot_ns();

    if (out_uncertainty)
        *out_uncertainty = 0;

    /* Root cgroup (ID 1) and invalid (ID 0) cannot be denied */
    if (leaf_cgroup_id <= 1)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return 0; /* Fail-safe on kernel internal worker tasks */

    /* Check leaf cgroup map entry directly first */
    struct kargus_lsm_policy_value *policy = bpf_map_lookup_elem(&kargus_denied_cgroups, &leaf_cgroup_id);
    if (policy) {
        __u32 active = policy->flags;
        if (policy->exec_lease_expiry_boot_ns && now_boot_ns >= policy->exec_lease_expiry_boot_ns)
            active &= ~KARGUS_DENY_EXEC;
        if (policy->socket_lease_expiry_boot_ns && now_boot_ns >= policy->socket_lease_expiry_boot_ns)
            active &= ~KARGUS_DENY_SOCKET;
        if (policy->file_lease_expiry_boot_ns && now_boot_ns >= policy->file_lease_expiry_boot_ns)
            active &= ~KARGUS_DENY_FILE;
        accumulated_flags |= active;
    }

    /* Traverse cgroup v2 ancestry via BPF CO-RE (bounded loop passes verifier).
     * If reading fails or task is in transitional state, mark uncertainty for
     * downstream scoped safe-hold while retaining leaf policy (R-04). */
    struct cgroup *cg = 0;
    if (BPF_CORE_READ_INTO(&cg, task, cgroups, dfl_cgrp) < 0 || !cg) {
        if (out_uncertainty)
            *out_uncertainty = KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN;
        return accumulated_flags;
    }

    int reached_root = 0;

    #pragma unroll
    for (int depth = 0; depth < 8; depth++) {
        struct cgroup_subsys_state *parent_css = 0;
        if (BPF_CORE_READ_INTO(&parent_css, cg, self.parent) < 0) {
            if (out_uncertainty)
                *out_uncertainty = KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN;
            break;
        }
        if (!parent_css) {
            reached_root = 1;
            break;
        }

        struct cgroup *parent = 0;
        if (BPF_CORE_READ_INTO(&parent, parent_css, cgroup) < 0 || !parent) {
            if (out_uncertainty)
                *out_uncertainty = KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN;
            break;
        }

        __u64 parent_id = 0;
        if (BPF_CORE_READ_INTO(&parent_id, parent, kn, id) < 0) {
            if (out_uncertainty)
                *out_uncertainty = KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN;
            break;
        }
        if (parent_id <= 1) {
            reached_root = 1;
            break;
        }

        policy = bpf_map_lookup_elem(&kargus_denied_cgroups, &parent_id);
        if (policy) {
            __u32 active = policy->flags;
            if (policy->exec_lease_expiry_boot_ns && now_boot_ns >= policy->exec_lease_expiry_boot_ns)
                active &= ~KARGUS_DENY_EXEC;
            if (policy->socket_lease_expiry_boot_ns && now_boot_ns >= policy->socket_lease_expiry_boot_ns)
                active &= ~KARGUS_DENY_SOCKET;
            if (policy->file_lease_expiry_boot_ns && now_boot_ns >= policy->file_lease_expiry_boot_ns)
                active &= ~KARGUS_DENY_FILE;
            accumulated_flags |= active;
        }
        cg = parent;
    }

    /* Fail-Closed Semantic Enforcement (Finding 1, INV-SEC-FAILCLOSED):
     * If the traversal hit the loop limit (depth == 8) without reaching the root cgroup,
     * uninspected ancestor policies exist. Default to conservative confinement (SAFE_HOLD). */
    if (!reached_root) {
        if (out_uncertainty)
            *out_uncertainty = KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN;
        accumulated_flags |= (KARGUS_DENY_EXEC | KARGUS_DENY_SOCKET | KARGUS_DENY_FILE | KARGUS_DENY_LIFECYCLE);
    }

    return accumulated_flags;
}

/*
 * LSM Hook: bprm_check_security
 * Intercepts binary execution attempts in fs/exec.c after file is opened
 * but before process memory is overwritten (flush_old_exec).
 */
SEC("lsm/bprm_check_security")
int BPF_PROG(kargus_bprm_check_security, struct linux_binprm *bprm, int ret)
{
    /* Preserve earlier BPF LSM decisions before policy checks or telemetry. */
    if (ret != 0)
        return ret;
#ifdef KARGUS_BPF_HAS_CTX
    /* Typed arguments are used; the libbpf raw context is intentionally unused. */
    (void)ctx;
#endif
    /* Step 1: Pointer Sanity & Kernel Worker Guard */
    if (!bprm)
        return 0;

    struct file *file = bprm->file;
    if (!file)
        return 0; /* Permit kernel internal workers with no backing file */

    __u64 now_boot_ns = bpf_ktime_get_boot_ns();
    __u64 cgroup_id = bpf_get_current_cgroup_id();

    /* Step 2: In-Kernel Fast-Path Denial (ADR-0015, Phase ENG-10) */
    __u32 traversal_uncertainty = 0;
    __u32 denied_flags = lookup_hierarchical_denied_flags(&traversal_uncertainty);
    if (denied_flags & KARGUS_DENY_EXEC) {
        /* Workload cgroup or ancestor is marked contained: deny immediately with -EPERM */
        return -1; /* -EPERM */
    }

    /* Scoped safe-hold under uncertainty (Finding 1, ADR-0015):
     * If ancestor traversal failed or is uncertain on a non-root cgroup, deny immediately. */
    if (traversal_uncertainty && bpf_get_current_cgroup_id() > 1) {
        return -1; /* -EPERM: Fail-closed scoped safe-hold */
    }

    /* Step 3: Zero-Copy Ring Buffer Reservation */
    /* Stack budget is 512B; allocating 640B record on stack triggers verifier rejection. */
    /* Reserving directly in ring buffer solves the stack ceiling cleanly. */
    struct kargus_event_record *record;
    record = (struct kargus_event_record *)bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
    if (!record) {
        /* Ring buffer saturated: account drop and fail-open to preserve system availability */
        record_telemetry_drop(now_boot_ns);
        return 0;
    }

    /* Step 4: Populate Header, Sequence & Snapshot Drop Counter */
    record->magic = KARGUS_EVENT_MAGIC;
    record->event_type = KARGUS_EVENT_EXEC;
    record->timestamp_ns = now_boot_ns;
    /* Avoid cross-core .bss atomics; FIFO ring buffer guarantees local order */
    record->sequence = 0;

    /* Snapshot global monotonic drop counter to guarantee monotonic telemetry across multi-core systems (SEC-KERN-04, INV-E06) */
    record->dropped_counter = (__u32)kargus_global_drops;

    /* Step 5: Extract Process Credentials, Command Name & Lineage */
    __u64 uid_gid = bpf_get_current_uid_gid();
    record->uid = (__u32)uid_gid;
    record->gid = (__u32)(uid_gid >> 32);
    record->flags = traversal_uncertainty;
    record->flags |= KARGUS_EXEC_FLAG_ATTEMPT; /* Execution attempt at bprm_check_security */

    bpf_get_current_comm(record->comm, sizeof(record->comm));

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    record->anchor.host_pid = (__u32)(pid_tgid >> 32);
    record->anchor.reserved0 = 0;

    __u64 parent_birth = 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        record->ppid = (__u32)BPF_CORE_READ(task, real_parent, tgid);
        record->anchor.pidfd_birth_nsec = BPF_CORE_READ(task, group_leader, start_boottime);
        record->anchor.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
        struct task_struct *parent_task = BPF_CORE_READ(task, real_parent);
        if (parent_task) {
            parent_birth = BPF_CORE_READ(parent_task, group_leader, start_boottime);
            record->anchor.reserved0 = (__u32)(parent_birth & 0xFFFFFFFF);
        } else {
            record->anchor.reserved0 = 0;
        }
    } else {
        record->ppid = 0;
        record->anchor.pidfd_birth_nsec = 0;
        record->anchor.mnt_ns_id = 0;
        record->anchor.reserved0 = 0;
    }

    /* Encode numeric cgroup-v2 inode ID (bytes 0..7) and full 64-bit parent birth timestamp (bytes 8..15) */
    *(__u64 *)(&record->anchor.cgroup_uuid[0]) = cgroup_id;
    *(__u64 *)(&record->anchor.cgroup_uuid[8]) = parent_birth;

    /* HostBootUUID is populated in Zone 1 during normalization */
    __builtin_memset(record->anchor.host_boot_uuid, 0, 16);

    /* Step 6: In-Kernel Path Resolution & Fileless Detection */
    long path_len = bpf_d_path(&file->f_path, (char *)record->payload, KARGUS_MAX_PATH_LEN);
    if (path_len > 0) {
        record->payload_len = (__u32)path_len;
    } else {
        /* Mark fileless in-memory execution (memfd_create / fexecve) per ADR-0025 */
        record->flags |= KARGUS_EXEC_FLAG_FILELESS;
        long fallback_len = bpf_probe_read_kernel_str(
            record->payload,
            KARGUS_MAX_PATH_LEN,
            (const void *)BPF_CORE_READ(bprm, filename)
        );
        if (fallback_len > 0) {
            record->payload_len = (__u32)fallback_len;
        } else {
            record->payload_len = 0;
            record->payload[0] = '\0';
        }
    }

    /* Strictly enforce boundary null termination */
    record->payload[KARGUS_MAX_PATH_LEN - 1] = '\0';

    /* Step 7: Atomic Ring Buffer Submission
     * Strict Invariant: Always pass flags = 0; rely on kernel native waitqueue_active check.
     * Never pass BPF_RB_NO_WAKEUP to prevent userspace epoll sleep race conditions. */
    record->observe_time_ns = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(record, 0);

    /* Allow execution to proceed */
    return 0;
}

/*
 * LSM Hook 2: socket_connect
 * Intercepts outbound socket connection attempts in net/socket.c.
 * Operationalizes Tier E2 (ISOLATE) by dropping egress network packets inline
 * and captures structured socket-connect evidence (C05-B02, REQ-OBS-001).
 */
SEC("lsm/socket_connect")
int BPF_PROG(kargus_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
    /* Preserve earlier BPF LSM decisions before policy checks or telemetry. */
    if (ret != 0)
        return ret;
#ifdef KARGUS_BPF_HAS_CTX
    /* Typed arguments are used; the libbpf raw context is intentionally unused. */
    (void)ctx;
#endif
    if (!sock)
        return 0;

    __u32 traversal_uncertainty = 0;
    __u32 denied_flags = lookup_hierarchical_denied_flags(&traversal_uncertainty);
    if (denied_flags & KARGUS_DENY_SOCKET) {
        return -13; /* -EACCES: Block outbound C2 / exfiltration immediately */
    }

    /* Scoped safe-hold under uncertainty (ADR-0002, ADR-0015, R-04):
     * If ancestor traversal failed on a non-root managed container cgroup, fail closed
     * on outbound network socket connections to prevent bypassing inherited egress containment. */
    if (traversal_uncertainty && bpf_get_current_cgroup_id() > 1) {
        return -13; /* -EACCES: Scoped safe-hold under uncertainty */
    }

    /* Telemetry Collection (C05-B02)
     * Invariant: Denial logic executes strictly BEFORE telemetry reservation.
     * Invariant: Telemetry exhaustion fails open (record_telemetry_drop) to preserve availability. */
    __u64 now_boot_ns = bpf_ktime_get_boot_ns();
    __u64 cgroup_id = bpf_get_current_cgroup_id();

    struct kargus_event_record *record;
    record = (struct kargus_event_record *)bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
    if (!record) {
        record_telemetry_drop(now_boot_ns);
        return 0;
    }

    /* Header & Monotonic Telemetry Tracking */
    record->magic = KARGUS_EVENT_MAGIC;
    record->event_type = KARGUS_EVENT_CONNECT;
    record->timestamp_ns = now_boot_ns;
    record->sequence = 0;

    record->dropped_counter = (__u32)kargus_global_drops;

    /* Process Credentials & Lineage */
    __u64 uid_gid = bpf_get_current_uid_gid();
    record->uid = (__u32)uid_gid;
    record->gid = (__u32)(uid_gid >> 32);
    record->flags = traversal_uncertainty;

    bpf_get_current_comm(record->comm, sizeof(record->comm));

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    record->anchor.host_pid = (__u32)(pid_tgid >> 32);
    record->anchor.reserved0 = 0;

    __u64 parent_birth = 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        record->ppid = (__u32)BPF_CORE_READ(task, real_parent, tgid);
        record->anchor.pidfd_birth_nsec = BPF_CORE_READ(task, group_leader, start_boottime);
        record->anchor.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
        struct task_struct *parent_task = BPF_CORE_READ(task, real_parent);
        if (parent_task) {
            parent_birth = BPF_CORE_READ(parent_task, group_leader, start_boottime);
            record->anchor.reserved0 = (__u32)(parent_birth & 0xFFFFFFFF);
        } else {
            record->anchor.reserved0 = 0;
        }
    } else {
        record->ppid = 0;
        record->anchor.pidfd_birth_nsec = 0;
        record->anchor.mnt_ns_id = 0;
        record->anchor.reserved0 = 0;
    }

    *(__u64 *)(&record->anchor.cgroup_uuid[0]) = cgroup_id;
    *(__u64 *)(&record->anchor.cgroup_uuid[8]) = parent_birth;
    __builtin_memset(record->anchor.host_boot_uuid, 0, 16);

    /* Zero out union payload (512 bytes) */
    __builtin_memset(&record->connect_payload, 0, sizeof(record->connect_payload));
    record->payload_len = sizeof(struct kargus_connect_payload_raw);

    /* Extract destination address, family, port, and flags */
    unsigned short sa_fam = 0;
    if (!address || addrlen < (int)sizeof(unsigned short)) {
        record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_TRUNCATED;
    } else {
        bpf_probe_read_kernel(&sa_fam, sizeof(sa_fam), &address->sa_family);
        record->connect_payload.family = sa_fam;
        record->connect_payload.addrlen = (unsigned int)addrlen;

        if (sa_fam == 2 /* AF_INET */) {
            if (addrlen < (int)sizeof(struct sockaddr_in)) {
                record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_TRUNCATED;
            } else {
                unsigned short sin_port = 0;
                unsigned int sin_addr = 0;
                bpf_probe_read_kernel(&sin_port, sizeof(sin_port), &((struct sockaddr_in *)address)->sin_port);
                bpf_probe_read_kernel(&sin_addr, sizeof(sin_addr), &((struct sockaddr_in *)address)->sin_addr.s_addr);
                record->connect_payload.dport = bpf_ntohs(sin_port);
                *(__u32 *)&record->connect_payload.dst_ip[0] = sin_addr;

                if (sin_addr == 0 || sin_port == 0) {
                    record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_ZERO_ENDPOINT;
                }
            }
        } else if (sa_fam == 10 /* AF_INET6 */) {
            if (addrlen < (int)sizeof(struct sockaddr_in6)) {
                record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_TRUNCATED;
            } else {
                unsigned short sin6_port = 0;
                bpf_probe_read_kernel(&sin6_port, sizeof(sin6_port), &((struct sockaddr_in6 *)address)->sin6_port);
                record->connect_payload.dport = bpf_ntohs(sin6_port);
                bpf_probe_read_kernel(record->connect_payload.dst_ip, 16, &((struct sockaddr_in6 *)address)->sin6_addr);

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
            bpf_probe_read_kernel_str(record->connect_payload.unix_path, sizeof(record->connect_payload.unix_path), ((struct sockaddr_un *)address)->sun_path);
            record->connect_payload.unix_path[sizeof(record->connect_payload.unix_path) - 1] = '\0';
        } else {
            record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_NON_IP;
            if (sa_fam == 0 /* AF_UNSPEC */) {
                record->connect_payload.connect_flags |= KARGUS_CONNECT_FLAG_UNSPEC;
            }
        }
    }

    /* Extract protocol if socket is available */
    if (sock) {
        struct sock *sk = (struct sock *)BPF_CORE_READ(sock, sk);
        if (sk) {
            record->connect_payload.protocol = (__u32)BPF_CORE_READ(sk, sk_protocol);
        }
    }

    /* Submit record to ring buffer with flags = 0 */
    record->observe_time_ns = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(record, 0);

    return 0;
}

/*
 * LSM Hook 3: file_open
 * Intercepts filesystem open operations in fs/open.c.
 * Operationalizes containment against ransomware and disk tampering.
 */
SEC("lsm/file_open")
int BPF_PROG(kargus_file_open, struct file *file, int ret)
{
    /* Preserve earlier BPF LSM decisions before policy checks or telemetry. */
    if (ret != 0)
        return ret;
#ifdef KARGUS_BPF_HAS_CTX
    /* Typed arguments are used; the libbpf raw context is intentionally unused. */
    (void)ctx;
#endif
    if (!file)
        return 0;

    __u32 traversal_uncertainty = 0;
    __u32 denied_flags = lookup_hierarchical_denied_flags(&traversal_uncertainty);
    if (denied_flags & KARGUS_DENY_FILE) {
        /* Deny write/truncate operations on contained workload */
        if (BPF_CORE_READ(file, f_flags) & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) {
            return -13; /* -EACCES: Read-only freeze */
        }
    }

    /* Scoped safe-hold under uncertainty (ADR-0002, ADR-0015, R-04):
     * If ancestor traversal failed on a non-root managed container cgroup, prevent
     * destructive modifications/writes while preserving benign reads. */
    if (traversal_uncertainty && bpf_get_current_cgroup_id() > 1) {
        if (BPF_CORE_READ(file, f_flags) & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) {
            return -13; /* -EACCES: Scoped safe-hold under uncertainty */
        }
    }

    /* Telemetry Collection (C05-B03)
     * Invariant: Denial logic executes strictly BEFORE telemetry reservation.
     * Invariant: Telemetry exhaustion fails open (record_telemetry_drop) to preserve availability. */
    __u64 now_boot_ns = bpf_ktime_get_boot_ns();
    __u64 cgroup_id = bpf_get_current_cgroup_id();

    struct kargus_event_record *record;
    record = (struct kargus_event_record *)bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
    if (!record) {
        record_telemetry_drop(now_boot_ns);
        return 0;
    }

    /* Header & Monotonic Telemetry Tracking */
    record->magic = KARGUS_EVENT_MAGIC;
    record->event_type = KARGUS_EVENT_FILE;
    record->timestamp_ns = now_boot_ns;
    record->sequence = 0;

    record->dropped_counter = (__u32)kargus_global_drops;

    /* Process Credentials & Lineage */
    __u64 uid_gid = bpf_get_current_uid_gid();
    record->uid = (__u32)uid_gid;
    record->gid = (__u32)(uid_gid >> 32);
    record->flags = traversal_uncertainty;

    bpf_get_current_comm(record->comm, sizeof(record->comm));

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    record->anchor.host_pid = (__u32)(pid_tgid >> 32);
    record->anchor.reserved0 = 0;

    __u64 parent_birth = 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        record->ppid = (__u32)BPF_CORE_READ(task, real_parent, tgid);
        record->anchor.pidfd_birth_nsec = BPF_CORE_READ(task, group_leader, start_boottime);
        record->anchor.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
        struct task_struct *parent_task = BPF_CORE_READ(task, real_parent);
        if (parent_task) {
            parent_birth = BPF_CORE_READ(parent_task, group_leader, start_boottime);
            record->anchor.reserved0 = (__u32)(parent_birth & 0xFFFFFFFF);
        } else {
            record->anchor.reserved0 = 0;
        }
    } else {
        record->ppid = 0;
        record->anchor.pidfd_birth_nsec = 0;
        record->anchor.mnt_ns_id = 0;
        record->anchor.reserved0 = 0;
    }

    *(__u64 *)(&record->anchor.cgroup_uuid[0]) = cgroup_id;
    *(__u64 *)(&record->anchor.cgroup_uuid[8]) = parent_birth;
    __builtin_memset(record->anchor.host_boot_uuid, 0, 16);

    /* Zero out union payload (512 bytes) */
    __builtin_memset(&record->file_payload, 0, sizeof(record->file_payload));
    record->payload_len = sizeof(struct kargus_file_payload_raw);

    unsigned int open_flags = (unsigned int)BPF_CORE_READ(file, f_flags);
    unsigned int f_mode = (unsigned int)BPF_CORE_READ(file, f_mode);
    record->file_payload.open_flags = open_flags;
    record->file_payload.mode = f_mode;

    struct inode *inode = (struct inode *)BPF_CORE_READ(file, f_inode);
    if (inode) {
        record->file_payload.inode = BPF_CORE_READ(inode, i_ino);
        struct super_block *sb = (struct super_block *)BPF_CORE_READ(inode, i_sb);
        if (sb) {
            record->file_payload.dev = BPF_CORE_READ(sb, s_dev);
        }
        unsigned short imode = (unsigned short)BPF_CORE_READ(inode, i_mode);
        if ((imode & 00170000) == 0040000 || (open_flags & 00200000 /* O_DIRECTORY */)) {
            record->file_payload.file_flags |= KARGUS_FILE_FLAG_DIRECTORY;
        }
    }

    if (open_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)) {
        record->file_payload.file_flags |= KARGUS_FILE_FLAG_WRITE_INTENT;
    }

    long path_res = bpf_d_path(&file->f_path, record->file_payload.path, sizeof(record->file_payload.path));
    if (path_res < 0) {
        record->file_payload.file_flags |= KARGUS_FILE_FLAG_ANONYMOUS;
        record->file_payload.path[0] = '\0';
        record->file_payload.path_len = 0;
    } else {
        record->file_payload.path[sizeof(record->file_payload.path) - 1] = '\0';
        record->file_payload.path_len = (unsigned int)path_res;
        /* Check if unlinked / deleted */
        for (int i = 0; i < 450; i++) {
            if (record->file_payload.path[i] == '(' &&
                record->file_payload.path[i+1] == 'd' &&
                record->file_payload.path[i+2] == 'e' &&
                record->file_payload.path[i+3] == 'l' &&
                record->file_payload.path[i+4] == 'e' &&
                record->file_payload.path[i+5] == 't' &&
                record->file_payload.path[i+6] == 'e' &&
                record->file_payload.path[i+7] == 'd' &&
                record->file_payload.path[i+8] == ')') {
                record->file_payload.file_flags |= KARGUS_FILE_FLAG_DELETED;
                break;
            }
            if (record->file_payload.path[i] == '\0') {
                break;
            }
        }
    }

    /* Submit record to ring buffer with flags = 0 */
    record->observe_time_ns = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(record, 0);

    return 0;
}

/*
 * In-Kernel eBPF LSM Probe: mmap_file
 * Intercepts memory mappings in mm/mmap.c (Phase 2, ARCH-PHASE2-SPEC-001)
 * Enforces W^X policy containment and emits telemetry for executable mappings.
 */
SEC("lsm/mmap_file")
int BPF_PROG(kargus_mmap_file, struct file *file, unsigned long reqprot,
             unsigned long prot, unsigned long flags, int ret)
{
    /* Preserve earlier BPF LSM decisions before policy checks or telemetry. */
    if (ret != 0)
        return ret;
#ifdef KARGUS_BPF_HAS_CTX
    (void)ctx;
#endif
    (void)reqprot;

    __u32 traversal_uncertainty = 0;
    __u32 denied_flags = lookup_hierarchical_denied_flags(&traversal_uncertainty);

    /* Invariant: Policy denial check strictly precedes ring buffer reservation */
    if (denied_flags & KARGUS_DENY_EXEC) {
        /* Line-rate block on W^X violation (simultaneous write and exec) */
        if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            return -13; /* -EACCES */
        }
    }

    /* Scoped safe-hold under uncertainty: if cgroup uncertain, block W^X */
    if (traversal_uncertainty && bpf_get_current_cgroup_id() > 1) {
        if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            return -13; /* -EACCES */
        }
    }

    /* Fast-path filter: Only collect telemetry for executable mappings or W^X attempts */
    if (!(prot & PROT_EXEC)) {
        return 0;
    }

    __u64 now_boot_ns = bpf_ktime_get_boot_ns();
    struct kargus_event_record *record;
    record = (struct kargus_event_record *)bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
    if (!record) {
        record_telemetry_drop(now_boot_ns);
        return 0;
    }

    /* Header & Monotonic Telemetry Tracking */
    record->magic = KARGUS_EVENT_MAGIC;
    record->event_type = KARGUS_EVENT_MMAP;
    record->timestamp_ns = now_boot_ns;
    record->sequence = 0;

    record->dropped_counter = (__u32)kargus_global_drops;

    /* Process Credentials & Lineage */
    __u64 uid_gid = bpf_get_current_uid_gid();
    record->uid = (__u32)uid_gid;
    record->gid = (__u32)(uid_gid >> 32);
    record->flags = traversal_uncertainty;

    bpf_get_current_comm(record->comm, sizeof(record->comm));

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    record->anchor.host_pid = (__u32)(pid_tgid >> 32);
    record->anchor.reserved0 = 0;

    __u64 parent_birth = 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        record->ppid = (__u32)BPF_CORE_READ(task, real_parent, tgid);
        record->anchor.pidfd_birth_nsec = BPF_CORE_READ(task, group_leader, start_boottime);
        record->anchor.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
        struct task_struct *parent_task = BPF_CORE_READ(task, real_parent);
        if (parent_task) {
            parent_birth = BPF_CORE_READ(parent_task, group_leader, start_boottime);
            record->anchor.reserved0 = (__u32)(parent_birth & 0xFFFFFFFF);
        } else {
            record->anchor.reserved0 = 0;
        }
    } else {
        record->ppid = 0;
        record->anchor.pidfd_birth_nsec = 0;
        record->anchor.mnt_ns_id = 0;
        record->anchor.reserved0 = 0;
    }

    /* Cgroup Identification & Full 64-bit Parent Birth Binding */
    __u64 cg_id = bpf_get_current_cgroup_id();
    *(__u64 *)(&record->anchor.cgroup_uuid[0]) = cg_id;
    *(__u64 *)(&record->anchor.cgroup_uuid[8]) = parent_birth;
    __builtin_memset(record->anchor.host_boot_uuid, 0, 16);

    /* Zero payload memory */
    __builtin_memset(&record->mmap_payload, 0, sizeof(record->mmap_payload));
    record->mmap_payload.prot = (__u32)prot;
    record->mmap_payload.flags = (__u32)flags;

    if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
        record->mmap_payload.mmap_flags |= KARGUS_MMAP_FLAG_WX_VIOLATION;
    }

    /* mmap_file exposes reqprot/prot/flags but no requested address or length. */
    record->mmap_payload.mmap_flags |= KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE;

    if (file) {
        long path_len = bpf_d_path(&file->f_path, record->mmap_payload.path, sizeof(record->mmap_payload.path));
        if (path_len > 0) {
            record->mmap_payload.path_len = (__u32)path_len;
        } else {
            record->mmap_payload.mmap_flags |= KARGUS_MMAP_FLAG_PATH_TRUNCATED;
            record->mmap_payload.path_len = 0;
        }
    } else {
        record->mmap_payload.mmap_flags |= KARGUS_MMAP_FLAG_FILELESS;
        const char anon_tag[] = "[anon]";
        __builtin_memcpy(record->mmap_payload.path, anon_tag, sizeof(anon_tag));
        record->mmap_payload.path_len = sizeof(anon_tag) - 1;
    }
    record->mmap_payload.path[sizeof(record->mmap_payload.path) - 1] = '\0';
    record->payload_len = sizeof(struct kargus_mmap_payload_raw);

    record->observe_time_ns = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(record, 0);

    return 0;
}

/*
 * In-Kernel eBPF LSM Probe: task_alloc (Process Fork / Clone)
 * Emits KARGUS_EVENT_LIFECYCLE with KARGUS_LIFECYCLE_FORK (C05-B04, REQ-BPF-001)
 */
SEC("lsm/task_alloc")
int BPF_PROG(kargus_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
    /* Preserve earlier BPF LSM decisions before policy checks or telemetry. */
    if (ret != 0)
        return ret;
#ifdef KARGUS_BPF_HAS_CTX
    /* Typed arguments are used; the libbpf raw context is intentionally unused. */
    (void)ctx;
#endif
    (void)clone_flags; /* This observation currently records lineage, not clone flags. */
    __u64 now_boot_ns = bpf_ktime_get_boot_ns();
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 host_pid = (__u32)(pid_tgid >> 32);

    /* Enforce safe-hold / active denial FIRST before telemetry reservation */
    __u32 traversal_uncertainty = 0;
    __u32 denied_flags = lookup_hierarchical_denied_flags(&traversal_uncertainty);
    if (denied_flags & KARGUS_DENY_LIFECYCLE) {
        return -1; /* -EPERM: drop unauthorized process spawning */
    }

    /* Reserve ring buffer space */
    struct kargus_event_record *record = (struct kargus_event_record *)bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
    if (!record) {
        record_telemetry_drop(now_boot_ns);
        return 0; /* Fail open for telemetry to preserve availability */
    }

    record->magic = KARGUS_EVENT_MAGIC;
    record->event_type = KARGUS_EVENT_LIFECYCLE;
    record->timestamp_ns = now_boot_ns;
    record->sequence = 0;

    record->dropped_counter = (__u32)kargus_global_drops;

    __u64 uid_gid = bpf_get_current_uid_gid();
    record->uid = (__u32)uid_gid;
    record->gid = (__u32)(uid_gid >> 32);
    record->flags = traversal_uncertainty;
    bpf_get_current_comm(record->comm, sizeof(record->comm));

    /* Parent anchor & lineage */
    record->anchor.host_pid = host_pid;
    record->anchor.reserved0 = 0;
    __u64 parent_birth = 0;
    struct task_struct *curr_task = (struct task_struct *)bpf_get_current_task();
    if (curr_task) {
        record->ppid = (__u32)BPF_CORE_READ(curr_task, real_parent, tgid);
        record->anchor.pidfd_birth_nsec = BPF_CORE_READ(curr_task, start_boottime);
        record->anchor.mnt_ns_id = BPF_CORE_READ(curr_task, nsproxy, mnt_ns, ns.inum);
        struct task_struct *parent_task = BPF_CORE_READ(curr_task, real_parent);
        if (parent_task) {
            parent_birth = BPF_CORE_READ(parent_task, start_boottime);
            record->anchor.reserved0 = (__u32)(parent_birth & 0xFFFFFFFF);
        }
    } else {
        record->ppid = 0;
        record->anchor.pidfd_birth_nsec = now_boot_ns;
        record->anchor.mnt_ns_id = 0;
    }

    *(__u64 *)(&record->anchor.cgroup_uuid[0]) = cgroup_id;
    *(__u64 *)(&record->anchor.cgroup_uuid[8]) = parent_birth;
    __builtin_memset(record->anchor.host_boot_uuid, 0, 16);

    /* Zero out union payload (512 bytes) */
    __builtin_memset(&record->lifecycle_payload, 0, sizeof(record->lifecycle_payload));
    record->payload_len = sizeof(struct kargus_lifecycle_payload_raw);

    /* Populate lifecycle payload */
    record->lifecycle_payload.lifecycle_subtype = KARGUS_LIFECYCLE_FORK;
    __u32 child_tgid = 0;
    if (task) {
        child_tgid = (__u32)BPF_CORE_READ(task, tgid);
    }
    record->lifecycle_payload.child_pid = child_tgid;
    record->lifecycle_payload.exit_code = 0;
    record->lifecycle_payload.new_uid = record->uid;
    record->lifecycle_payload.new_gid = record->gid;
    record->lifecycle_payload._pad = 0;

    /* Populate child process anchor */
    record->lifecycle_payload.child_anchor.host_pid = child_tgid;
    record->lifecycle_payload.child_anchor.pidfd_birth_nsec = now_boot_ns;
    record->lifecycle_payload.child_anchor.mnt_ns_id = record->anchor.mnt_ns_id;
    record->lifecycle_payload.child_anchor.reserved0 = (__u32)(record->anchor.pidfd_birth_nsec & 0xFFFFFFFF);
    *(__u64 *)(&record->lifecycle_payload.child_anchor.cgroup_uuid[0]) = cgroup_id;
    *(__u64 *)(&record->lifecycle_payload.child_anchor.cgroup_uuid[8]) = record->anchor.pidfd_birth_nsec;
    __builtin_memset(record->lifecycle_payload.child_anchor.host_boot_uuid, 0, 16);

    /* Submit record to ring buffer with flags = 0 */
    record->observe_time_ns = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(record, 0);

    return 0;
}

/*
 * In-Kernel eBPF LSM Probe: task_free (Process Exit / Termination)
 * Emits KARGUS_EVENT_LIFECYCLE with KARGUS_LIFECYCLE_EXIT (C05-B04, REQ-BPF-001)
 */
SEC("lsm/task_free")
int BPF_PROG(kargus_task_free, struct task_struct *task)
{
#ifdef KARGUS_BPF_HAS_CTX
    /* Typed arguments are used; the libbpf raw context is intentionally unused. */
    (void)ctx;
#endif
    __u64 now_boot_ns = bpf_ktime_get_boot_ns();
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 host_pid = 0;
    if (task) {
        host_pid = (__u32)BPF_CORE_READ(task, tgid);
    }
    if (host_pid == 0) {
        __u64 pid_tgid = bpf_get_current_pid_tgid();
        host_pid = (__u32)(pid_tgid >> 32);
    }

    /* Reserve ring buffer space */
    struct kargus_event_record *record = (struct kargus_event_record *)bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
    if (!record) {
        record_telemetry_drop(now_boot_ns);
        return 0;
    }

    record->magic = KARGUS_EVENT_MAGIC;
    record->event_type = KARGUS_EVENT_LIFECYCLE;
    record->timestamp_ns = now_boot_ns;
    record->sequence = 0;

    record->dropped_counter = (__u32)kargus_global_drops;

    __u64 uid_gid = bpf_get_current_uid_gid();
    record->uid = (__u32)uid_gid;
    record->gid = (__u32)(uid_gid >> 32);
    record->flags = 0;
    bpf_get_current_comm(record->comm, sizeof(record->comm));

    record->anchor.host_pid = host_pid;
    record->anchor.reserved0 = 0;
    __u64 parent_birth = 0;
    if (task) {
        record->ppid = (__u32)BPF_CORE_READ(task, real_parent, tgid);
        record->anchor.pidfd_birth_nsec = BPF_CORE_READ(task, start_boottime);
        record->anchor.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
        struct task_struct *parent_task = BPF_CORE_READ(task, real_parent);
        if (parent_task) {
            parent_birth = BPF_CORE_READ(parent_task, start_boottime);
            record->anchor.reserved0 = (__u32)(parent_birth & 0xFFFFFFFF);
        }
    } else {
        record->ppid = 0;
        record->anchor.pidfd_birth_nsec = now_boot_ns;
        record->anchor.mnt_ns_id = 0;
    }

    *(__u64 *)(&record->anchor.cgroup_uuid[0]) = cgroup_id;
    *(__u64 *)(&record->anchor.cgroup_uuid[8]) = parent_birth;
    __builtin_memset(record->anchor.host_boot_uuid, 0, 16);

    /* Zero out union payload (512 bytes) */
    __builtin_memset(&record->lifecycle_payload, 0, sizeof(record->lifecycle_payload));
    record->payload_len = sizeof(struct kargus_lifecycle_payload_raw);

    record->lifecycle_payload.lifecycle_subtype = KARGUS_LIFECYCLE_EXIT;
    record->lifecycle_payload.child_pid = host_pid;
    if (task) {
        record->lifecycle_payload.exit_code = (unsigned int)BPF_CORE_READ(task, exit_code);
    } else {
        record->lifecycle_payload.exit_code = 0;
    }
    record->lifecycle_payload.new_uid = record->uid;
    record->lifecycle_payload.new_gid = record->gid;
    record->lifecycle_payload._pad = 0;

    record->observe_time_ns = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(record, 0);

    return 0;
}

/* SN-OBS: scheduler lifecycle observation (ENG-02-B04, ADR-0017).
 * The older LSM task_alloc/task_free bodies above remain available for source
 * compatibility; they are not lifecycle observation attachment points. Scheduler
 * fork runs after child identity initialization, and exit runs before namespaces
 * and cgroups are released. These observers never enforce policy.
 */
static __always_inline int scheduler_anchor(struct task_struct *task,
                                           struct kargus_process_anchor_raw *anchor)
{
    if (!task)
        return 0;
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader)
        return 0;
    __builtin_memset(anchor, 0, sizeof(*anchor));
    __u64 birth = BPF_CORE_READ(leader, start_boottime);
    __u32 pid = BPF_CORE_READ(task, tgid);
    __u64 mount_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
    __u64 cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
    anchor->host_pid = pid;
    anchor->pidfd_birth_nsec = birth;
    anchor->mnt_ns_id = mount_ns;
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    __u64 parent_birth = 0;
    if (parent) {
        struct task_struct *parent_leader = BPF_CORE_READ(parent, group_leader);
        if (parent_leader)
            parent_birth = BPF_CORE_READ(parent_leader, start_boottime);
    }
    anchor->reserved0 = (__u32)parent_birth;
    *(__u64 *)&anchor->cgroup_uuid[0] = cgroup_id;
    *(__u64 *)&anchor->cgroup_uuid[8] = parent_birth;
    if (!birth || !pid || !mount_ns || !cgroup_id)
        return 0; /* Preserve known fields for diagnostics; never invent missing identity. */
    return 1;
}

static __always_inline int emit_scheduler_lifecycle(struct task_struct *target,
                                                    struct task_struct *child,
                                                    __u32 subtype)
{
    __u64 now_ns = bpf_ktime_get_boot_ns();
    struct kargus_event_record *record = bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
    if (!record) {
        record_telemetry_drop(now_ns);
        return 0;
    }
    __builtin_memset(record, 0, sizeof(*record));
    if (!scheduler_anchor(target, &record->anchor) ||
        (child && !scheduler_anchor(child, &record->lifecycle_payload.child_anchor))) {
        /* Reservation is committed as an explicit invalid/incomplete observation,
         * then rejected by Zone 1. Do not conceal uncertainty as a process exit. */
        record->magic = KARGUS_EVENT_MAGIC;
        record->event_type = KARGUS_EVENT_LIFECYCLE;
        record->timestamp_ns = now_ns;
        record->observe_time_ns = bpf_ktime_get_boot_ns();
        record->payload_len = sizeof(record->lifecycle_payload);
        record->lifecycle_payload.lifecycle_subtype = subtype;
        bpf_ringbuf_submit(record, 0);
        return 0;
    }
    record->magic = KARGUS_EVENT_MAGIC;
    record->event_type = KARGUS_EVENT_LIFECYCLE;
    record->timestamp_ns = now_ns;
    record->payload_len = sizeof(record->lifecycle_payload);
    record->dropped_counter = (__u32)kargus_global_drops;
    record->uid = BPF_CORE_READ(target, real_cred, uid.val);
    record->gid = BPF_CORE_READ(target, real_cred, gid.val);
    record->ppid = BPF_CORE_READ(target, real_parent, tgid);
    (void)BPF_CORE_READ_INTO(record->comm, target, comm);
    record->comm[sizeof(record->comm) - 1] = '\0';
    record->lifecycle_payload.lifecycle_subtype = subtype;
    if (child) {
        record->lifecycle_payload.child_pid = BPF_CORE_READ(child, tgid);
        record->lifecycle_payload.new_uid = BPF_CORE_READ(child, real_cred, uid.val);
        record->lifecycle_payload.new_gid = BPF_CORE_READ(child, real_cred, gid.val);
    } else {
        record->lifecycle_payload.child_pid = record->anchor.host_pid;
        record->lifecycle_payload.exit_code = BPF_CORE_READ(target, exit_code);
        record->lifecycle_payload.new_uid = record->uid;
        record->lifecycle_payload.new_gid = record->gid;
    }
    record->observe_time_ns = bpf_ktime_get_boot_ns();
    bpf_ringbuf_submit(record, 0);
    return 0;
}

SEC("raw_tp/sched_process_fork")
int BPF_PROG(kargus_sched_process_fork, struct task_struct *parent, struct task_struct *child)
{
#ifdef KARGUS_BPF_HAS_CTX
    (void)ctx;
#endif
    if (!parent || !child)
        return 0;
    if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
        return 0; /* A new thread is not a new TGID process lifetime. */
    return emit_scheduler_lifecycle(parent, child, KARGUS_LIFECYCLE_FORK);
}

SEC("raw_tp/sched_process_exit")
int BPF_PROG(kargus_sched_process_exit, struct task_struct *task)
{
#ifdef KARGUS_BPF_HAS_CTX
    (void)ctx;
#endif
    if (!task)
        return 0;
    /* do_exit decrements signal->live before this tracepoint. A leader can
     * exit first; read the group count rather than assuming pid == tgid. */
    struct signal_struct *signal = BPF_CORE_READ(task, signal);
    if (!signal || BPF_CORE_READ(signal, live.counter) != 0)
        return 0;
    return emit_scheduler_lifecycle(task, 0, KARGUS_LIFECYCLE_EXIT);
}
