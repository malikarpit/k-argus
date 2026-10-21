#ifndef __KARGUS_BPF_COMMON_H__
#define __KARGUS_BPF_COMMON_H__

#include "kargus_process_anchor.h"

#define KARGUS_BPF_ABI_VERSION 2U
#define KARGUS_EVENT_MAGIC 0x4B415247U /* "KARG" in ASCII */

/* Event Types */
#define KARGUS_EVENT_EXEC    1
#define KARGUS_EVENT_CONNECT 2
#define KARGUS_EVENT_FILE    3

/* Execution Attribute Flags */
#define KARGUS_EXEC_FLAG_FILELESS           (1U << 0) /* Anonymous in-memory execution (memfd_create) */
#define KARGUS_EXEC_FLAG_PATH_TRUNCATED     (1U << 1) /* Path exceeded KARGUS_MAX_PATH_LEN */
#define KARGUS_EXEC_FLAG_INTERPRETER        (1U << 2) /* Script shebang / dynamic linker execution */
#define KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN (1U << 3) /* Cgroup ancestor traversal uncertain/failed (R-04) */
#define KARGUS_EXEC_FLAG_ATTEMPT            (1U << 4) /* Pre-exec bprm_check_security authorization attempt */
#define KARGUS_EXEC_FLAG_COMMITTED          (1U << 5) /* Post-exec confirmed binary execution */
#define KARGUS_EXEC_FLAG_NONTERMINATED      (1U << 6) /* Path buffer was not null terminated at entry */
#define KARGUS_EXEC_FLAG_FAILED             (1U << 7) /* Exec attempt failed or was denied */

/* In-Kernel Containment Policy Flags (ADR-0015, Phase ENG-10) */
#define KARGUS_DENY_EXEC    (1U << 0) /* Drop binary execution in bprm_check_security (-EPERM) */
#define KARGUS_DENY_SOCKET  (1U << 1) /* Drop outbound socket connect in socket_connect (-EACCES) */
#define KARGUS_DENY_FILE    (1U << 2) /* Drop unauthorized write/trunc in file_open (-EACCES) */

/* ABI v2 LSM policy: each denial class expires independently in CLOCK_BOOTTIME. */
struct kargus_lsm_policy_value {
    unsigned int flags;
    unsigned int reserved;
    unsigned long long exec_lease_expiry_boot_ns;
    unsigned long long socket_lease_expiry_boot_ns;
    unsigned long long file_lease_expiry_boot_ns;
} __attribute__((aligned(8)));

/* Sizing & Memory Limits */
#define KARGUS_RINGBUF_SIZE        (4 * 1024 * 1024) /* 4 MB unified lock-free ring buffer */
#define KARGUS_MAX_DENIED_CGROUPS  1024              /* Max entries for fast-path blocked cgroups */
#define KARGUS_MAX_PATH_LEN        512               /* Max executable path payload length */

/*
 * Per-CPU drop accounting structure to eliminate cross-CPU atomic cache bouncing
 */
struct kargus_drop_stats {
    unsigned long long total_drops;
    unsigned long long last_drop_ns;
} __attribute__((aligned(8)));

/*
 * Kernel ring buffer event record
 * Total size: 640 bytes (10 * 64-byte cache lines), perfectly aligned
 */
struct kargus_event_record {
    unsigned int magic;                          /* 4 bytes: KARGUS_EVENT_MAGIC */
    unsigned int event_type;                     /* 4 bytes: KARGUS_EVENT_EXEC */
    unsigned long long timestamp_ns;             /* 8 bytes: Event capture boottime (ns) */
    unsigned long long sequence;                 /* 8 bytes: Monotonic event sequence counter */
    unsigned int payload_len;                    /* 4 bytes: Length of string in payload */
    unsigned int dropped_counter;                /* 4 bytes: Snapshot of dropped events */
    unsigned int ppid;                           /* 4 bytes: Parent Process ID (tgid) */
    unsigned int uid;                            /* 4 bytes: Process Real User ID */
    unsigned int gid;                            /* 4 bytes: Process Real Group ID */
    unsigned int flags;                          /* 4 bytes: KARGUS_EXEC_FLAG_* */
    char comm[16];                               /* 16 bytes: Task command name */
    struct kargus_process_anchor_raw anchor;     /* 56 bytes: Canonical 5-tuple process anchor (bytes 64..119) */
    union {
        unsigned char _reserved_pad[8];          /* 8 bytes: Padding to 128-byte cache line boundary (bytes 120..127) */
        unsigned long long observe_time_ns;      /* 8 bytes: Kernel ringbuf commit stamp (bytes 120..127) - t_o */
    };
    unsigned char payload[KARGUS_MAX_PATH_LEN];  /* 512 bytes: Null-terminated executable path (bytes 128..639) */
} __attribute__((aligned(8)));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct kargus_process_anchor_raw) == 56, "kargus_process_anchor_raw must be exactly 56 bytes");
_Static_assert(sizeof(struct kargus_event_record) == 640, "kargus_event_record must be exactly 640 bytes (10 * 64B cache lines)");
_Static_assert(sizeof(struct kargus_lsm_policy_value) == 32, "kargus_lsm_policy_value must be exactly 32 bytes");
_Static_assert(__builtin_offsetof(struct kargus_event_record, anchor) == 64, "anchor must start at offset 64");
_Static_assert(__builtin_offsetof(struct kargus_event_record, payload) == 128, "payload must start at offset 128");
#endif

#endif /* __KARGUS_BPF_COMMON_H__ */
