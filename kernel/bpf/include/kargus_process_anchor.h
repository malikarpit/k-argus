#ifndef __KARGUS_PROCESS_ANCHOR_H__
#define __KARGUS_PROCESS_ANCHOR_H__

/*
 * Canonical 5-tuple process anchor to eliminate Linux PID rollover race conditions:
 * <HostBootUUID, cgroup_id, pidfd_birth_nsec, host_pid, mnt_ns_id>
 * Conforms to ADR-0017 and SPEC-OP-01.
 */
struct kargus_process_anchor_raw {
    unsigned char host_boot_uuid[16];   /* 16 bytes: Host boot ID from /proc/sys/kernel/random/boot_id */
    unsigned char cgroup_uuid[16];       /* legacy field name; first 8 bytes are native-endian cgroup-v2 inode ID */
    unsigned long long pidfd_birth_nsec; /* 8 bytes: Monotonic birth timestamp from task->start_boottime */
    unsigned int host_pid;               /* 4 bytes: Host root namespace process PID */
    unsigned int reserved0;              /* 4 bytes: Explicit padding to ensure 8-byte field alignment */
    unsigned long long mnt_ns_id;        /* 8 bytes: Mount namespace inode number */
} __attribute__((aligned(8)));

#endif /* __KARGUS_PROCESS_ANCHOR_H__ */
