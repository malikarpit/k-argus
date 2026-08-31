#ifndef __KARGUS_PROCESS_ANCHOR_H__
#define __KARGUS_PROCESS_ANCHOR_H__

/*
 * Canonical 5-tuple process anchor to eliminate Linux PID rollover race conditions:
 * <HostBootUUID, cgroup_uuid, pidfd_birth_nsec, host_pid, mnt_ns_id>
 */
struct kargus_process_anchor_raw {
    unsigned char host_boot_uuid[16];
    unsigned char cgroup_uuid[16];
    unsigned long long pidfd_birth_nsec;
    unsigned int host_pid;
    unsigned int reserved0;
    unsigned long long mnt_ns_id;
} __attribute__((aligned(8)));

#endif /* __KARGUS_PROCESS_ANCHOR_H__ */
