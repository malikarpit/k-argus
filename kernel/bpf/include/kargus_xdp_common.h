#ifndef __KARGUS_XDP_COMMON_H__
#define __KARGUS_XDP_COMMON_H__

/*
 * kernel/bpf/include/kargus_xdp_common.h
 *
 * Shared data structures and contracts between in-kernel XDP filter
 * and userspace Target PEP actuator.
 * Conforms to ADR-0010, ADR-0015, ADR-0020, ADR-0024, and Problem 5 §7.
 */

#ifndef __VMLINUX_H__
#ifdef __linux__
#include <linux/types.h>
#else
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef unsigned char __u8;
#endif
#endif

/* Maximum capacity of the in-kernel LPM trie */
#define KARGUS_XDP_MAX_BLOCKED_PREFIXES 16384
#define KARGUS_XDP_ABI_VERSION 2ULL

/* Action Codes */
#define KARGUS_XDP_ACT_PASS 0
#define KARGUS_XDP_ACT_DROP 1

/* Threat Reason Codes */
#define KARGUS_XDP_REASON_UNKNOWN     0
#define KARGUS_XDP_REASON_C2_BEACON   1
#define KARGUS_XDP_REASON_EXFILTRATION 2
#define KARGUS_XDP_REASON_FLOOD_ATTACK 3
#define KARGUS_XDP_REASON_PORT_SCAN   4

/*
 * In-Kernel LPM Trie Key Structure
 * Compatible with BPF_MAP_TYPE_LPM_TRIE requirements:
 * The first 4 bytes MUST be prefixlen (in bits: 0 to 32 for IPv4).
 * Total size: 8 bytes.
 */
struct kargus_lpm_key {
    __u32 prefixlen;   /* 4 bytes: Prefix length in bits (0..32) */
    __u8  data[4];     /* 4 bytes: IPv4 address bytes in network byte order */
} __attribute__((packed));

/*
 * In-Kernel LPM Trie Key Structure for IPv6
 * Compatible with BPF_MAP_TYPE_LPM_TRIE requirements:
 * The first 4 bytes MUST be prefixlen (in bits: 0 to 128 for IPv6).
 * Total size: 20 bytes.
 */
struct kargus_lpm_key_v6 {
    __u32 prefixlen;   /* 4 bytes: Prefix length in bits (0..128) */
    __u8  data[16];    /* 16 bytes: IPv6 address bytes in network byte order */
} __attribute__((packed));

/*
 * In-Kernel Action Value Structure
 * Stored in kargus_blocked_ips LPM trie map.
 * ABI v2 is 40 bytes. The version prevents old monotonic-clock entries from
 * being interpreted as CLOCK_BOOTTIME deadlines.
 */
struct kargus_xdp_action_val {
    __u32 action;           /* 4 bytes: KARGUS_XDP_ACT_DROP or PASS */
    __u8  reason_code;      /* 1 byte: Threat reason code */
    __u8  reserved[3];      /* 3 bytes: Alignment padding */
    __u64 lease_expiry_ns;  /* 8 bytes: CLOCK_BOOTTIME deadline; 0 = permanent */
    __u64 drop_count;       /* 8 bytes: In-kernel atomic dropped packets counter */
    __u64 byte_count;       /* 8 bytes: In-kernel atomic dropped bytes counter */
    __u64 abi_version;      /* 8 bytes: KARGUS_XDP_ABI_VERSION */
} __attribute__((aligned(8)));

/*
 * Per-CPU Global XDP Telemetry Counters
 * Stored in kargus_xdp_stats_map per-CPU array.
 * Total size: 48 bytes.
 */
struct kargus_xdp_stats {
    __u64 rx_packets;
    __u64 rx_bytes;
    __u64 dropped_packets;
    __u64 dropped_bytes;
    __u64 passed_packets;
    __u64 parse_errors;
} __attribute__((aligned(8)));

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct kargus_lpm_key) == 8, "kargus_lpm_key must be exactly 8 bytes");
_Static_assert(sizeof(struct kargus_lpm_key_v6) == 20, "kargus_lpm_key_v6 must be exactly 20 bytes");
_Static_assert(sizeof(struct kargus_xdp_action_val) == 40, "kargus_xdp_action_val must be exactly 40 bytes");
_Static_assert(sizeof(struct kargus_xdp_stats) == 48, "kargus_xdp_stats must be exactly 48 bytes");
#endif

#endif /* __KARGUS_XDP_COMMON_H__ */
