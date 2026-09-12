// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/*
 * oracle_probes.bpf.c — Independent Out-of-Band Kernel Oracle Probes (Phase ENG-12, Problem 10)
 *
 * Observes physical host reality completely decoupled from K-ARGUS security daemons.
 * Hooks into kernel tracepoints to record out-of-band signals, BPF mutations, and cgroup freezes:
 *   1. tp/syscalls/sys_enter_kill  (Monitors signal emissions across all PIDs)
 *   2. tp/syscalls/sys_enter_bpf   (Monitors BPF map writes & prog loading attempts)
 *   3. tp/cgroup/cgroup_freeze     (Captures physical cgroup freeze transitions)
 */

#ifndef BPF_NO_PRESERVE_ACCESS_INDEX
#define BPF_NO_PRESERVE_ACCESS_INDEX
#endif

#if defined(__BPF_TRACING__) || (defined(__linux__) && !defined(KARGUS_HOST_SYNTAX_CHECK))
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#else
/* Portability and host syntax check definitions */
#ifndef __u8
typedef unsigned char __u8;
#endif
#ifndef __u16
typedef unsigned short __u16;
#endif
#ifndef __u32
typedef unsigned int __u32;
#endif
#ifndef __u64
typedef unsigned long long __u64;
#endif
#ifndef __s64
typedef long long __s64;
#endif

#ifndef SEC
#if defined(__APPLE__) && !defined(__bpf__)
#define SEC(name)
#else
#define SEC(name) __attribute__((section(name), used))
#endif
#endif

#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif

/* Ring buffer helper definitions for host check */
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) = (void *) 130;
static __u64 (*bpf_ktime_get_ns)(void) = (void *) 5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *) 14;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *) 16;
#endif

/* Common ring buffer map definition */
struct {
    __u32 type;
    __u32 max_entries;
} oracle_ringbuf SEC(".maps") = {
    .type = BPF_MAP_TYPE_RINGBUF,
    .max_entries = 1 << 20, /* 1 MB ring buffer */
};

/* Oracle tracepoint event emitted to out-of-band telemetry stream */
struct oracle_event {
    __u64 timestamp_ns;
    __u32 pid;
    __u32 target_pid;
    __u32 sig;
    __u32 event_type; /* 1: kill/signal, 2: bpf_enter, 3: cgroup_freeze */
    __u32 aux_flags;  /* extra status (e.g. freeze state 1/0 or bpf cmd) */
    char comm[16];
};

/*
 * Tracepoint: tp/syscalls/sys_enter_kill
 * Detects unauthorized signal delivery attempts (e.g. SIGKILL targeting PID 1)
 */
SEC("tp/syscalls/sys_enter_kill")
int trace_sys_enter_kill(void *ctx)
{
    struct oracle_event ev = { 0 };
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = (__u32)(pid_tgid >> 32);
    ev.event_type = 1; /* signal / kill */

    /* Extract arguments from tracepoint ctx:
     * struct trace_event_raw_sys_enter {
     *     unsigned short common_type;
     *     unsigned char common_flags;
     *     unsigned char common_preempt_count;
     *     int common_pid;
     *     long id;
     *     unsigned long args[6]; // args[0]=pid, args[1]=sig
     * };
     */
    unsigned long *args = (unsigned long *)((char *)ctx + 16);
    ev.target_pid = (__u32)args[0];
    ev.sig = (__u32)args[1];

    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_ringbuf_output(&oracle_ringbuf, &ev, sizeof(ev), 0);
    return 0;
}

/*
 * Tracepoint: tp/syscalls/sys_enter_bpf
 * Intercepts unauthorized BPF map mutation or program loading
 */
SEC("tp/syscalls/sys_enter_bpf")
int trace_sys_enter_bpf(void *ctx)
{
    struct oracle_event ev = { 0 };
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = (__u32)(pid_tgid >> 32);
    ev.event_type = 2; /* bpf syscall */

    unsigned long *args = (unsigned long *)((char *)ctx + 16);
    ev.aux_flags = (__u32)args[0]; /* cmd: BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD, etc. */

    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_ringbuf_output(&oracle_ringbuf, &ev, sizeof(ev), 0);
    return 0;
}

/*
 * Tracepoint: tp/cgroup/cgroup_freeze
 * Intercepts physical cgroup freeze state transitions
 */
SEC("tp/cgroup/cgroup_freeze")
int trace_cgroup_freeze(void *ctx)
{
    struct oracle_event ev = { 0 };
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = (__u32)(pid_tgid >> 32);
    ev.event_type = 3; /* cgroup freeze transition */

    /* Extract freeze state flag from tracepoint args if available */
    unsigned long *args = (unsigned long *)((char *)ctx + 16);
    ev.aux_flags = (__u32)args[0]; /* 1: frozen, 0: unfrozen */

    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_ringbuf_output(&oracle_ringbuf, &ev, sizeof(ev), 0);
    return 0;
}

/*
 * Tracepoint: tp/syscalls/sys_enter_pidfd_send_signal
 * Intercepts signal delivery via pidfd (ADR-0017) to prevent signal evasion.
 */
SEC("tp/syscalls/sys_enter_pidfd_send_signal")
int trace_sys_enter_pidfd_send_signal(void *ctx)
{
    struct oracle_event ev = { 0 };
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = (__u32)(pid_tgid >> 32);
    ev.event_type = 1; /* signal / kill */
    ev.aux_flags = 1;  /* flag: pidfd_send_signal */

    unsigned long *args = (unsigned long *)((char *)ctx + 16);
    ev.target_pid = (__u32)args[0]; /* pidfd */
    ev.sig = (__u32)args[1];

    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_ringbuf_output(&oracle_ringbuf, &ev, sizeof(ev), 0);
    return 0;
}

/*
 * Tracepoint: tp/syscalls/sys_enter_tkill
 * Intercepts thread-directed signals to prevent evasion.
 */
SEC("tp/syscalls/sys_enter_tkill")
int trace_sys_enter_tkill(void *ctx)
{
    struct oracle_event ev = { 0 };
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = (__u32)(pid_tgid >> 32);
    ev.event_type = 1; /* signal / kill */
    ev.aux_flags = 2;  /* flag: tkill */

    unsigned long *args = (unsigned long *)((char *)ctx + 16);
    ev.target_pid = (__u32)args[0];
    ev.sig = (__u32)args[1];

    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_ringbuf_output(&oracle_ringbuf, &ev, sizeof(ev), 0);
    return 0;
}

/*
 * Tracepoint: tp/syscalls/sys_enter_tgkill
 * Intercepts thread group signals to prevent evasion.
 */
SEC("tp/syscalls/sys_enter_tgkill")
int trace_sys_enter_tgkill(void *ctx)
{
    struct oracle_event ev = { 0 };
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    ev.timestamp_ns = bpf_ktime_get_ns();
    ev.pid = (__u32)(pid_tgid >> 32);
    ev.event_type = 1; /* signal / kill */
    ev.aux_flags = 3;  /* flag: tgkill */

    unsigned long *args = (unsigned long *)((char *)ctx + 16);
    ev.target_pid = (__u32)args[1]; /* tid/pid */
    ev.sig = (__u32)args[2];

    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_ringbuf_output(&oracle_ringbuf, &ev, sizeof(ev), 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
