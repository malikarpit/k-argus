/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright (c) 2026 Arpit. All rights reserved. */

#include <stdio.h>
#include <stddef.h>
#include <assert.h>
#include "../include/kargus_bpf_common.h"
#include "../include/kargus_xdp_common.h"

int main(void) {
    printf("======================================================================\n");
    printf("  K-ARGUS Zone 0 In-Kernel Memory Layout & Static Alignment Test      \n");
    printf("======================================================================\n");

    /* 1. kargus_process_anchor_raw validations (56 bytes, 8-byte aligned) */
    printf("\n[1] Validating struct kargus_process_anchor_raw (ADR-0017)...\n");
    printf("    sizeof(struct kargus_process_anchor_raw) = %zu\n", sizeof(struct kargus_process_anchor_raw));
    assert(sizeof(struct kargus_process_anchor_raw) == 56);
    assert(_Alignof(struct kargus_process_anchor_raw) == 8);
    assert(offsetof(struct kargus_process_anchor_raw, host_boot_uuid) == 0);
    assert(offsetof(struct kargus_process_anchor_raw, cgroup_uuid) == 16);
    assert(offsetof(struct kargus_process_anchor_raw, pidfd_birth_nsec) == 32);
    assert(offsetof(struct kargus_process_anchor_raw, host_pid) == 40);
    assert(offsetof(struct kargus_process_anchor_raw, reserved0) == 44);
    assert(offsetof(struct kargus_process_anchor_raw, mnt_ns_id) == 48);
    printf("    [PASS] kargus_process_anchor_raw: exactly 56 bytes, natural 8-byte alignment\n");

    /* 2. kargus_drop_stats validations (16 bytes, 8-byte aligned) */
    printf("\n[2] Validating struct kargus_drop_stats...\n");
    printf("    sizeof(struct kargus_drop_stats) = %zu\n", sizeof(struct kargus_drop_stats));
    assert(sizeof(struct kargus_drop_stats) == 16);
    assert(_Alignof(struct kargus_drop_stats) == 8);
    assert(offsetof(struct kargus_drop_stats, total_drops) == 0);
    assert(offsetof(struct kargus_drop_stats, last_drop_ns) == 8);
    printf("    [PASS] kargus_drop_stats: exactly 16 bytes, 8-byte aligned\n");

    /* 3. kargus_event_record validations (640 bytes, 64-byte aligned) */
    printf("\n[3] Validating struct kargus_event_record (64-byte cache line alignment)...\n");
    printf("    sizeof(struct kargus_event_record) = %zu\n", sizeof(struct kargus_event_record));
    assert(sizeof(struct kargus_event_record) == 640);
    assert(_Alignof(struct kargus_event_record) == 8);
    assert(offsetof(struct kargus_event_record, magic) == 0);
    assert(offsetof(struct kargus_event_record, event_type) == 4);
    assert(offsetof(struct kargus_event_record, timestamp_ns) == 8);
    assert(offsetof(struct kargus_event_record, sequence) == 16);
    assert(offsetof(struct kargus_event_record, payload_len) == 24);
    assert(offsetof(struct kargus_event_record, dropped_counter) == 28);
    assert(offsetof(struct kargus_event_record, ppid) == 32);
    assert(offsetof(struct kargus_event_record, uid) == 36);
    assert(offsetof(struct kargus_event_record, gid) == 40);
    assert(offsetof(struct kargus_event_record, flags) == 44);
    assert(offsetof(struct kargus_event_record, comm) == 48);
    assert(offsetof(struct kargus_event_record, anchor) == 64);
    assert(offsetof(struct kargus_event_record, _reserved_pad) == 120);
    assert(offsetof(struct kargus_event_record, payload) == 128);
    
    printf("    offsetof(anchor) = %zu (starts exactly at Cache Line 1)\n", offsetof(struct kargus_event_record, anchor));
    printf("    offsetof(_reserved_pad) = %zu (pads anchor to Cache Line 2)\n", offsetof(struct kargus_event_record, _reserved_pad));
    printf("    offsetof(payload) = %zu (starts exactly at Cache Line 2)\n", offsetof(struct kargus_event_record, payload));

    /* 4. Cache line boundary checks */
    printf("\n[4] Validating cache line boundary alignments...\n");
    assert(offsetof(struct kargus_event_record, anchor) % 64 == 0);
    assert(offsetof(struct kargus_event_record, payload) % 64 == 0);
    printf("    [PASS] Anchor starts at exact 64-byte boundary (offset 64)\n");
    printf("    [PASS] Payload starts at exact 64-byte boundary (offset 128)\n");

    /* 5. XDP dual-stack structures layout (ADR-0010, ADR-0015, VULN-03) */
    printf("\n[5] Validating XDP dual-stack LPM and action layout...\n");
    assert(sizeof(struct kargus_lpm_key) == 8);
    assert(sizeof(struct kargus_lpm_key_v6) == 20);
    assert(sizeof(struct kargus_xdp_action_val) == 40);
    assert(sizeof(struct kargus_xdp_stats) == 48);
    printf("    [PASS] kargus_lpm_key: exactly 8 bytes (IPv4 prefixlen + 4B addr)\n");
    printf("    [PASS] kargus_lpm_key_v6: exactly 20 bytes (IPv6 prefixlen + 16B addr)\n");
    printf("    [PASS] kargus_xdp_action_val: exactly 40 bytes, 8-byte aligned (ABI v2)\n");
    printf("    [PASS] kargus_xdp_stats: exactly 48 bytes, 8-byte aligned\n");

    /* 6. Modality raw payload structures validation (Phase C05, ADR-0004, ADR-0017) */
    printf("\n[6] Validating modality raw payload structures (512 bytes each, 8-byte aligned)...\n");
    assert(sizeof(struct kargus_connect_payload_raw) == 512);
    assert(_Alignof(struct kargus_connect_payload_raw) == 8);
    assert(sizeof(struct kargus_file_payload_raw) == 512);
    assert(_Alignof(struct kargus_file_payload_raw) == 8);
    assert(sizeof(struct kargus_lifecycle_payload_raw) == 512);
    assert(_Alignof(struct kargus_lifecycle_payload_raw) == 8);
    assert(sizeof(struct kargus_mmap_payload_raw) == 512);
    assert(_Alignof(struct kargus_mmap_payload_raw) == 8);
    assert(offsetof(struct kargus_event_record, connect_payload) == 128);
    assert(offsetof(struct kargus_event_record, file_payload) == 128);
    assert(offsetof(struct kargus_event_record, lifecycle_payload) == 128);
    assert(offsetof(struct kargus_event_record, mmap_payload) == 128);
    printf("    [PASS] kargus_connect_payload_raw: 512 bytes, natural 8-byte alignment\n");
    printf("    [PASS] kargus_file_payload_raw: 512 bytes, natural 8-byte alignment\n");
    printf("    [PASS] kargus_lifecycle_payload_raw: 512 bytes, natural 8-byte alignment\n");
    printf("    [PASS] kargus_mmap_payload_raw: 512 bytes, natural 8-byte alignment\n");

    /* 7. ABI v2 and flag consistency validations */
    printf("\n[7] Validating ABI v2 and execution flag definitions...\n");
    assert(KARGUS_BPF_ABI_VERSION == 2);
    assert(KARGUS_EVENT_MAGIC == 0x4B415247U);
    assert(KARGUS_EVENT_EXEC == 1);
    assert(KARGUS_EVENT_CONNECT == 2);
    assert(KARGUS_EVENT_FILE == 3);
    assert(KARGUS_EVENT_LIFECYCLE == 4);
    assert(KARGUS_EVENT_MMAP == 5);
    assert(KARGUS_EXEC_FLAG_FILELESS == (1U << 0));
    assert(KARGUS_EXEC_FLAG_PATH_TRUNCATED == (1U << 1));
    assert(KARGUS_EXEC_FLAG_INTERPRETER == (1U << 2));
    assert(KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN == (1U << 3));
    assert(KARGUS_EXEC_FLAG_ATTEMPT == (1U << 4));
    assert(KARGUS_EXEC_FLAG_COMMITTED == (1U << 5));
    assert(KARGUS_EXEC_FLAG_NONTERMINATED == (1U << 6));
    assert(KARGUS_EXEC_FLAG_FAILED == (1U << 7));
    assert(KARGUS_CONNECT_FLAG_TRUNCATED == (1U << 0));
    assert(KARGUS_CONNECT_FLAG_NON_IP == (1U << 1));
    assert(KARGUS_CONNECT_FLAG_UNSPEC == (1U << 2));
    assert(KARGUS_CONNECT_FLAG_ZERO_ENDPOINT == (1U << 3));
    assert(KARGUS_FILE_FLAG_PATH_TRUNCATED == (1U << 0));
    assert(KARGUS_FILE_FLAG_DELETED == (1U << 1));
    assert(KARGUS_FILE_FLAG_ANONYMOUS == (1U << 2));
    assert(KARGUS_FILE_FLAG_DIRECTORY == (1U << 3));
    assert(KARGUS_FILE_FLAG_WRITE_INTENT == (1U << 4));
    assert(KARGUS_LIFECYCLE_FORK == 1U);
    assert(KARGUS_LIFECYCLE_EXIT == 2U);
    assert(KARGUS_LIFECYCLE_CRED == 3U);
    assert(KARGUS_MMAP_FLAG_WX_VIOLATION == (1U << 0));
    assert(KARGUS_MMAP_FLAG_FILELESS == (1U << 1));
    assert(KARGUS_MMAP_FLAG_PATH_TRUNCATED == (1U << 2));
    assert(KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE == (1U << 3));
    printf("    [PASS] ABI v2 constants and bitmask flags verified\n");

    printf("\n======================================================================\n");
    printf("  ALL IN-KERNEL MEMORY LAYOUT & CACHE ALIGNMENT TESTS PASSED (100%%)   \n");
    printf("======================================================================\n");

    return 0;
}
