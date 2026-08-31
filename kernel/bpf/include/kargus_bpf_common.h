#ifndef __KARGUS_BPF_COMMON_H__
#define __KARGUS_BPF_COMMON_H__

#include "kargus_process_anchor.h"

#define KARGUS_EVENT_MAGIC 0x4B415247U /* "KARG" */

#define KARGUS_EVENT_EXEC    1
#define KARGUS_EVENT_CONNECT 2
#define KARGUS_EVENT_FILE    3

/*
 * Kernel ring buffer event record (64-byte aligned header)
 */
struct kargus_event_record {
    unsigned int magic;
    unsigned int event_type;
    unsigned long long timestamp_ns;
    unsigned long long sequence;
    unsigned int payload_len;
    unsigned int dropped_counter;
    struct kargus_process_anchor_raw anchor;
    unsigned char payload[512];
} __attribute__((aligned(64)));

#endif /* __KARGUS_BPF_COMMON_H__ */
