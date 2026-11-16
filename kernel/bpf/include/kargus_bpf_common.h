#ifndef __KARGUS_BPF_COMMON_H__
#define __KARGUS_BPF_COMMON_H__

#include "kargus_process_anchor.h"

#define KARGUS_BPF_ABI_VERSION 2U
#define KARGUS_EVENT_MAGIC 0x4B415247U /* "KARG" in ASCII */

/* Event Types */
#define KARGUS_EVENT_EXEC      1 /* Exec attempt intercepted at bprm_check_security */
#define KARGUS_EVENT_CONNECT   2 /* Socket connect attempt intercepted at socket_connect */
#define KARGUS_EVENT_FILE      3 /* File access attempt intercepted at file_open */
#define KARGUS_EVENT_LIFECYCLE 4 /* Task lifecycle event (fork/exit/creds) */
#define KARGUS_EVENT_MMAP      5 /* Memory mapping attempt intercepted at mmap_file */

/* Execution Attribute Flags */
#define KARGUS_EXEC_FLAG_FILELESS           (1U << 0) /* Anonymous in-memory execution (memfd_create) */
#define KARGUS_EXEC_FLAG_PATH_TRUNCATED     (1U << 1) /* Path exceeded KARGUS_MAX_PATH_LEN */
#define KARGUS_EXEC_FLAG_INTERPRETER        (1U << 2) /* Script shebang / dynamic linker execution */
#define KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN (1U << 3) /* Cgroup ancestor traversal uncertain/failed (R-04) */
#define KARGUS_EXEC_FLAG_ATTEMPT            (1U << 4) /* LSM check: exec attempt (pre-image overwrite, not committed) */
#define KARGUS_EXEC_FLAG_COMMITTED          (1U << 5) /* Post-exec confirmation (e.g. sched_process_exec) */
#define KARGUS_EXEC_FLAG_NONTERMINATED      (1U << 6) /* Path string missing null-termination in buffer */
#define KARGUS_EXEC_FLAG_FAILED             (1U << 7) /* Exec attempt failed or was denied */

/* Connect Specific Flags */
#define KARGUS_CONNECT_FLAG_TRUNCATED     (1U << 0) /* Raw sockaddr was shorter than expected */
#define KARGUS_CONNECT_FLAG_NON_IP        (1U << 1) /* Non-IPv4/IPv6 address family (e.g. AF_UNIX) */
#define KARGUS_CONNECT_FLAG_UNSPEC        (1U << 2) /* Unspecified address family (AF_UNSPEC) */
#define KARGUS_CONNECT_FLAG_ZERO_ENDPOINT (1U << 3) /* Destination IP or port is zero (blind spot) */

#ifndef bpf_ntohs
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_ntohs(x) __builtin_bswap16((unsigned short)(x))
#define bpf_htons(x) __builtin_bswap16((unsigned short)(x))
#elif defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define bpf_ntohs(x) ((unsigned short)(x))
#define bpf_htons(x) ((unsigned short)(x))
#else
#define bpf_ntohs(x) ((unsigned short)((((unsigned short)(x) & 0xFF) << 8) | (((unsigned short)(x) >> 8) & 0xFF)))
#define bpf_htons(x) bpf_ntohs(x)
#endif
#endif

/* File Specific Flags */
#define KARGUS_FILE_FLAG_PATH_TRUNCATED   (1U << 0) /* Path exceeded max buffer capacity */
#define KARGUS_FILE_FLAG_DELETED          (1U << 1) /* File marked (deleted) in dentry */
#define KARGUS_FILE_FLAG_ANONYMOUS        (1U << 2) /* Anonymous/memfd/pipe file */
#define KARGUS_FILE_FLAG_DIRECTORY        (1U << 3) /* Target is a directory */
#define KARGUS_FILE_FLAG_WRITE_INTENT     (1U << 4) /* O_WRONLY, O_RDWR, O_CREAT, or O_TRUNC */

/* Lifecycle Specific Subtypes */
#define KARGUS_LIFECYCLE_FORK             1U
#define KARGUS_LIFECYCLE_EXIT             2U
#define KARGUS_LIFECYCLE_CRED             3U

/* Mmap Specific Flags (Phase 2, W^X and in-memory execution defense) */
#define KARGUS_MMAP_FLAG_WX_VIOLATION     (1U << 0) /* Simultaneous PROT_WRITE | PROT_EXEC */
#define KARGUS_MMAP_FLAG_FILELESS         (1U << 1) /* Anonymous or memfd_create mapping */
#define KARGUS_MMAP_FLAG_PATH_TRUNCATED   (1U << 2) /* File path exceeded buffer capacity */
#define KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE (1U << 3) /* mmap_file ABI provides no requested address or length */

#ifndef PROT_READ
#define PROT_READ  0x1
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4
#endif

/* In-Kernel Containment Policy Flags (ADR-0015, Phase ENG-10) */
#define KARGUS_DENY_EXEC    (1U << 0) /* Drop binary execution in bprm_check_security (-EPERM) */
#define KARGUS_DENY_SOCKET  (1U << 1) /* Drop outbound socket connect in socket_connect (-EACCES) */
#define KARGUS_DENY_FILE    (1U << 2) /* Drop unauthorized write/trunc in file_open (-EACCES) */
#define KARGUS_DENY_LIFECYCLE (1U << 3) /* Drop unauthorized process fork in task_alloc (-EPERM) */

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
 * Raw socket connect event payload (512 bytes, fits inside kargus_event_record.payload)
 */
struct kargus_connect_payload_raw {
    unsigned short family;         /* 2 bytes: Address family (AF_INET, AF_INET6, AF_UNIX, etc.) */
    unsigned short dport;          /* 2 bytes: Destination port in host byte order (uint16_t) */
    unsigned int addrlen;          /* 4 bytes: Length of raw sockaddr passed to connect(2) */
    unsigned int connect_flags;    /* 4 bytes: KARGUS_CONNECT_FLAG_* */
    unsigned int protocol;         /* 4 bytes: IP protocol (IPPROTO_TCP=6, IPPROTO_UDP=17) */
    unsigned char dst_ip[16];      /* 16 bytes: IPv4 (first 4 bytes) or IPv6 (16 bytes) */
    char unix_path[108];           /* 108 bytes: UNIX domain socket path if AF_UNIX */
    unsigned char _reserved[372];  /* 372 bytes: Padding to exact 512 bytes */
} __attribute__((aligned(8)));

/*
 * Raw file open event payload (512 bytes, fits inside kargus_event_record.payload)
 */
struct kargus_file_payload_raw {
    unsigned int open_flags;       /* 4 bytes: Kernel file->f_flags */
    unsigned int mode;             /* 4 bytes: File mode / permissions */
    unsigned int file_flags;       /* 4 bytes: KARGUS_FILE_FLAG_* */
    unsigned int path_len;         /* 4 bytes: Length of null-terminated path */
    unsigned long long inode;      /* 8 bytes: Target file inode number */
    unsigned long long dev;        /* 8 bytes: Target file device ID */
    unsigned char _reserved[16];   /* 16 bytes: Header padding to 48 bytes */
    char path[464];                /* 464 bytes: Null-terminated file path */
} __attribute__((aligned(8)));

/*
 * Raw lifecycle event payload (512 bytes, fits inside kargus_event_record.payload)
 */
struct kargus_lifecycle_payload_raw {
    unsigned int lifecycle_subtype;          /* 4 bytes: KARGUS_LIFECYCLE_* (FORK=1, EXIT=2, CRED=3) */
    unsigned int child_pid;                  /* 4 bytes: Target/child host PID */
    unsigned int exit_code;                  /* 4 bytes: Process exit code / termination signal */
    unsigned int new_uid;                    /* 4 bytes: New effective UID on cred transition */
    unsigned int new_gid;                    /* 4 bytes: New effective GID on cred transition */
    unsigned int _pad;                       /* 4 bytes: Padding for 8-byte alignment */
    struct kargus_process_anchor_raw child_anchor; /* 56 bytes: Child canonical 5-tuple anchor */
    unsigned char _reserved[432];            /* 432 bytes: Padding to exact 512 bytes */
} __attribute__((aligned(8)));

/*
 * Raw mmap event payload (512 bytes, fits inside kargus_event_record.payload)
 * Conforms to Phase 2 W^X defense and microarchitectural alignment
 */
struct kargus_mmap_payload_raw {
    unsigned int prot;                       /* 4 bytes: Protection flags (PROT_READ, WRITE, EXEC) */
    unsigned int flags;                      /* 4 bytes: Mapping flags (MAP_SHARED, PRIVATE, ANONYMOUS) */
    unsigned int mmap_flags;                 /* 4 bytes: KARGUS_MMAP_FLAG_* */
    unsigned int path_len;                   /* 4 bytes: Length of null-terminated backing path */
    unsigned long long addr;                 /* 8 bytes: Requested mapping address / hint */
    unsigned long long len;                  /* 8 bytes: Requested mapping length in bytes */
    unsigned long long pgoff;                /* 8 bytes: File offset in pages */
    unsigned char _reserved[8];              /* 8 bytes: Header padding to 48 bytes */
    char path[464];                          /* 464 bytes: Null-terminated file path */
} __attribute__((aligned(8)));

/*
 * Kernel ring buffer event record
 * Total size: 640 bytes (10 * 64-byte cache lines), perfectly aligned
 */
struct kargus_event_record {
    unsigned int magic;                          /* 4 bytes: KARGUS_EVENT_MAGIC */
    unsigned int event_type;                     /* 4 bytes: KARGUS_EVENT_* */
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
    union {
        unsigned char payload[KARGUS_MAX_PATH_LEN];  /* 512 bytes: Null-terminated executable path (bytes 128..639) */
        struct kargus_connect_payload_raw connect_payload;
        struct kargus_file_payload_raw file_payload;
        struct kargus_lifecycle_payload_raw lifecycle_payload;
        struct kargus_mmap_payload_raw mmap_payload;
    };
} __attribute__((aligned(8)));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct kargus_process_anchor_raw) == 56, "kargus_process_anchor_raw must be exactly 56 bytes");
_Static_assert(sizeof(struct kargus_connect_payload_raw) == 512, "kargus_connect_payload_raw must be exactly 512 bytes");
_Static_assert(sizeof(struct kargus_file_payload_raw) == 512, "kargus_file_payload_raw must be exactly 512 bytes");
_Static_assert(sizeof(struct kargus_lifecycle_payload_raw) == 512, "kargus_lifecycle_payload_raw must be exactly 512 bytes");
_Static_assert(sizeof(struct kargus_mmap_payload_raw) == 512, "kargus_mmap_payload_raw must be exactly 512 bytes");
_Static_assert(sizeof(struct kargus_event_record) == 640, "kargus_event_record must be exactly 640 bytes (10 * 64B cache lines)");
_Static_assert(sizeof(struct kargus_lsm_policy_value) == 32, "kargus_lsm_policy_value must be exactly 32 bytes");
_Static_assert(__builtin_offsetof(struct kargus_event_record, anchor) == 64, "anchor must start at offset 64");
_Static_assert(__builtin_offsetof(struct kargus_event_record, payload) == 128, "payload must start at offset 128");
_Static_assert(__builtin_offsetof(struct kargus_event_record, connect_payload) == 128, "connect_payload must start at offset 128");
_Static_assert(__builtin_offsetof(struct kargus_event_record, file_payload) == 128, "file_payload must start at offset 128");
_Static_assert(__builtin_offsetof(struct kargus_event_record, lifecycle_payload) == 128, "lifecycle_payload must start at offset 128");
_Static_assert(__builtin_offsetof(struct kargus_event_record, mmap_payload) == 128, "mmap_payload must start at offset 128");
#endif

#endif /* __KARGUS_BPF_COMMON_H__ */
