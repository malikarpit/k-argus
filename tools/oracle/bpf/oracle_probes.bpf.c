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

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef long long __s64;

#define BPF_MAP_TYPE_RINGBUF 27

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
    __u32 aux_flags;
    char comm[16];
};

/* Ring buffer helper definitions */
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) = (void *) 130;
static __u64 (*bpf_ktime_get_ns)(void) = (void *) 5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *) 14;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *) 16;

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

    bpf_get_current_comm(&ev.comm, sizeof(ev.comm));

    bpf_ringbuf_output(&oracle_ringbuf, &ev, sizeof(ev), 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
