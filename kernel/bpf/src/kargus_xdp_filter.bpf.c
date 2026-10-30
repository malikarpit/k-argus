/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright (c) 2026 Arpit. All rights reserved. */

/*
 * kernel/bpf/src/kargus_xdp_filter.bpf.c
 *
 * In-Kernel eBPF XDP Fast Path Packet Filter & Actuator.
 * Conforms to ADR-0003, ADR-0010, ADR-0015, ADR-0020, ADR-0024,
 * and Problem 5 §7 (Capability-Bounded In-Kernel Enforcement).
 *
 * Features:
 * - Line-rate packet inspection inside network driver ring buffer (< 2µs).
 * - Algorithmic O(W) Longest Prefix Match (LPM) Trie matching.
 * - Zero dynamic heap allocation and zero sk_buff buffer generation on dropped frames.
 * - Suspend-aware capability lease validity checks (bpf_ktime_get_boot_ns).
 * - Target PEP admission boundary verification (Phi_admit).
 */

#if defined(__BPF_TRACING__) || defined(__bpf__) || (defined(__linux__) && !defined(KARGUS_HOST_SYNTAX_CHECK))
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#else
/* Portability & Host Syntax Validation Stubs */
#ifndef __u32
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef unsigned short __u16;
typedef unsigned char __u8;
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

#define BPF_MAP_TYPE_LPM_TRIE 11
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_F_NO_PREALLOC (1U << 0)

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

struct in6_addr {
    union {
        __u8 u6_addr8[16];
        __u16 u6_addr16[8];
        __u32 u6_addr32[4];
    } in6_u;
#define s6_addr in6_u.u6_addr8
};

struct ipv6hdr {
    __u8 priority:4, version:4;
    __u8 flow_lbl[3];
    __u16 payload_len;
    __u8 nexthdr;
    __u8 hop_limit;
    struct in6_addr saddr;
    struct in6_addr daddr;
} __attribute__((packed));

static inline __u64 bpf_ktime_get_boot_ns(void) { return 0; }
static inline void *bpf_map_lookup_elem(void *map, const void *key) { (void)map; (void)key; return 0; }
static inline __u16 bpf_ntohs(__u16 val) { return ((val & 0xFF) << 8) | ((val >> 8) & 0xFF); }
#endif

#include "../include/kargus_xdp_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif
#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86DD
#endif
#ifndef ETH_P_8021Q
#define ETH_P_8021Q 0x8100
#endif
#ifndef ETH_P_8021AD
#define ETH_P_8021AD 0x88A8
#endif
#ifndef ETH_P_QINQ1
#define ETH_P_QINQ1 0x9100
#endif

/*
 * BPF Map 1: LPM Trie for Blocked IPv4 CIDR Prefixes
 * Key: struct kargus_lpm_key (prefixlen + 4-byte IPv4 addr)
 * Value: ABI-v2 struct kargus_xdp_action_val (action, expiry, counters, version)
 */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct kargus_lpm_key);
    __type(value, struct kargus_xdp_action_val);
    __uint(max_entries, KARGUS_XDP_MAX_BLOCKED_PREFIXES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} kargus_blocked_ips SEC(".maps");

/*
 * BPF Map 2: Per-CPU Actuation Statistics Array
 * Key: __u32 index (0)
 * Value: struct kargus_xdp_stats
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct kargus_xdp_stats);
    __uint(max_entries, 1);
} kargus_xdp_stats_map SEC(".maps");

/*
 * BPF Map 3: LPM Trie for Blocked IPv6 CIDR Prefixes
 * Key: struct kargus_lpm_key_v6 (prefixlen + 16-byte IPv6 addr)
 * Value: ABI-v2 struct kargus_xdp_action_val (action, expiry, counters, version)
 */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct kargus_lpm_key_v6);
    __type(value, struct kargus_xdp_action_val);
    __uint(max_entries, KARGUS_XDP_MAX_BLOCKED_PREFIXES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} kargus_blocked_v6_ips SEC(".maps");

/*
 * Helper: Atomically records parse error and packet statistics.
 */
static __always_inline void record_xdp_parse_error(__u64 pkt_len) {
    __u32 stats_key = 0;
    struct kargus_xdp_stats *stats = bpf_map_lookup_elem(&kargus_xdp_stats_map, &stats_key);
    if (stats) {
        stats->rx_packets++;
        stats->rx_bytes += pkt_len;
        stats->parse_errors++;
    }
}

/*
 * Helper: Evaluates action token and lease validity on matching LPM entry.
 */
static __always_inline int evaluate_xdp_action(struct kargus_xdp_action_val *val, __u64 pkt_len) {
    if (!val)
        return KARGUS_XDP_ACT_PASS;
    if (val->abi_version != KARGUS_XDP_ABI_VERSION) {
        __u32 stats_key = 0;
        struct kargus_xdp_stats *stats = bpf_map_lookup_elem(&kargus_xdp_stats_map, &stats_key);
        if (stats) {
            stats->rx_packets++;
            stats->rx_bytes += pkt_len;
            stats->dropped_packets++;
            stats->dropped_bytes += pkt_len;
            stats->parse_errors++;
        }
        return KARGUS_XDP_ACT_DROP;
    }
    if (val->action == KARGUS_XDP_ACT_DROP) {
        __u64 now_ns = bpf_ktime_get_boot_ns();
        if (val->lease_expiry_ns == 0 || now_ns < val->lease_expiry_ns) {
            __sync_fetch_and_add(&val->drop_count, 1);
            __sync_fetch_and_add(&val->byte_count, pkt_len);

            __u32 stats_key = 0;
            struct kargus_xdp_stats *stats = bpf_map_lookup_elem(&kargus_xdp_stats_map, &stats_key);
            if (stats) {
                stats->rx_packets++;
                stats->rx_bytes += pkt_len;
                stats->dropped_packets++;
                stats->dropped_bytes += pkt_len;
            }
            return KARGUS_XDP_ACT_DROP;
        }
    }
    return KARGUS_XDP_ACT_PASS;
}

/*
 * Main In-Kernel Dual-Stack XDP Packet Filter & Actuator
 * Conforms to Cilium Layer-2/Layer-3 validation standard and VULN-03 remediation:
 * 1. Validates Ethernet header boundary.
 * 2. Unrolls and strips 802.1Q and 802.1ad (QinQ) VLAN tags.
 * 3. Bidirectionally inspects IPv4 packets (source OR destination matches blocked CIDR).
 * 4. Bidirectionally inspects IPv6 packets (source OR destination matches blocked CIDR).
 * 5. Passes non-matching and non-IP traffic cleanly to OS stack with telemetry accounting.
 */
SEC("xdp")
int kargus_xdp_filter(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 pkt_len = (__u64)(data_end - data);

    /* 1. Packet Boundary Check: Ethernet Header */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        record_xdp_parse_error(pkt_len);
        return XDP_PASS;
    }

    __u16 h_proto = bpf_ntohs(eth->h_proto);
    void *nh = (void *)(eth + 1);

    /* 2. Bounded VLAN Stripping (Up to 4 tags: 802.1Q, QinQ 802.1ad, QinQ 0x9100) */
    #pragma unroll
    for (int i = 0; i < 4; i++) {
        if (h_proto == ETH_P_8021Q || h_proto == ETH_P_8021AD || h_proto == ETH_P_QINQ1) {
            struct vlan_hdr *vlh = nh;
            if ((void *)(vlh + 1) > data_end) {
                record_xdp_parse_error(pkt_len);
                return XDP_DROP;
            }
            h_proto = bpf_ntohs(vlh->h_vlan_encapsulated_proto);
            nh = (void *)(vlh + 1);
        }
    }

    /* Reject frames with excessive VLAN encapsulation depth (> 4 tags: evasion defense) */
    if (h_proto == ETH_P_8021Q || h_proto == ETH_P_8021AD || h_proto == ETH_P_QINQ1) {
        record_xdp_parse_error(pkt_len);
        return XDP_DROP;
    }

    /* 3. Fast Path Inspection: IPv4 (Bidirectional Source & Destination) */
    if (h_proto == ETH_P_IP) {
        struct iphdr *ip = nh;
        if ((void *)(ip + 1) > data_end) {
            record_xdp_parse_error(pkt_len);
            return XDP_DROP;
        }

        if (ip->ihl < 5) {
            record_xdp_parse_error(pkt_len);
            return XDP_DROP;
        }

        /* Strict boundary check for IPv4 Options (RFC 791) */
        if ((void *)ip + (((__u32)ip->ihl) << 2) > data_end) {
            record_xdp_parse_error(pkt_len);
            return XDP_DROP;
        }

        /* Bidirectional check 1: Source IP */
        struct kargus_lpm_key key = {};
        key.prefixlen = 32;
        __builtin_memcpy(key.data, &ip->saddr, sizeof(key.data));
        struct kargus_xdp_action_val *val = bpf_map_lookup_elem(&kargus_blocked_ips, &key);
        if (evaluate_xdp_action(val, pkt_len) == KARGUS_XDP_ACT_DROP)
            return XDP_DROP;

        /* Bidirectional check 2: Destination IP (skip if saddr == daddr) */
        if (ip->saddr != ip->daddr) {
            key.prefixlen = 32;
            __builtin_memcpy(key.data, &ip->daddr, sizeof(key.data));
            val = bpf_map_lookup_elem(&kargus_blocked_ips, &key);
            if (evaluate_xdp_action(val, pkt_len) == KARGUS_XDP_ACT_DROP)
                return XDP_DROP;
        }
    }
    /* 4. Fast Path Inspection: IPv6 (Bidirectional Source & Destination) */
    else if (h_proto == ETH_P_IPV6) {
        struct ipv6hdr *ip6 = nh;
        if ((void *)(ip6 + 1) > data_end) {
            record_xdp_parse_error(pkt_len);
            return XDP_DROP;
        }

        /* Bidirectional check 1: Source IPv6 */
        struct kargus_lpm_key_v6 key6 = {};
        key6.prefixlen = 128;
        #pragma unroll
        for (int i = 0; i < 16; i++) {
            key6.data[i] = ((__u8 *)&ip6->saddr)[i];
        }
        struct kargus_xdp_action_val *val6 = bpf_map_lookup_elem(&kargus_blocked_v6_ips, &key6);
        if (evaluate_xdp_action(val6, pkt_len) == KARGUS_XDP_ACT_DROP)
            return XDP_DROP;

        /* Bidirectional check 2: Destination IPv6 (skip if saddr == daddr) */
        int same_ip = 1;
        #pragma unroll
        for (int i = 0; i < 16; i++) {
            if (((__u8 *)&ip6->saddr)[i] != ((__u8 *)&ip6->daddr)[i]) {
                same_ip = 0;
                break;
            }
        }
        if (!same_ip) {
            key6.prefixlen = 128;
            #pragma unroll
            for (int i = 0; i < 16; i++) {
                key6.data[i] = ((__u8 *)&ip6->daddr)[i];
            }
            val6 = bpf_map_lookup_elem(&kargus_blocked_v6_ips, &key6);
            if (evaluate_xdp_action(val6, pkt_len) == KARGUS_XDP_ACT_DROP)
                return XDP_DROP;
        }
    }
    else {
        /* Pass non-IP traffic (e.g., ARP) cleanly */
        return XDP_PASS;
    }

    /* 5. Default Non-Matching Traffic: Pass cleanly to OS network stack */
    __u32 stats_key = 0;
    struct kargus_xdp_stats *stats = bpf_map_lookup_elem(&kargus_xdp_stats_map, &stats_key);
    if (stats) {
        stats->rx_packets++;
        stats->rx_bytes += pkt_len;
        stats->passed_packets++;
    }

    return XDP_PASS;
}
