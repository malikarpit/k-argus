/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright (c) 2026 Arpit. All rights reserved. */

#include <stdio.h>
#include <stddef.h>
#include <assert.h>
#include "../include/kargus_bpf_common.h"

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
    assert(_Alignof(struct kargus_event_record) == 64);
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

    printf("\n======================================================================\n");
    printf("  ALL IN-KERNEL MEMORY LAYOUT & CACHE ALIGNMENT TESTS PASSED (100%%)   \n");
    printf("======================================================================\n");

    return 0;
}
