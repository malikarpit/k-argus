#ifndef __KARGUS_BPF_SHIM_H__
#define __KARGUS_BPF_SHIM_H__

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kargus_bpf_context;

/* Callback signature: returns 0 on success, negative on error */
typedef int (*kargus_sample_cb)(void *ctx, const void *data, size_t size);

/* Lifecycle management */
struct kargus_bpf_context *kargus_bpf_init(const char *obj_path);
void kargus_bpf_set_callback(struct kargus_bpf_context *ctx, kargus_sample_cb cb, void *cb_ctx);
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms);
int kargus_bpf_consume(struct kargus_bpf_context *ctx);
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx);
void kargus_bpf_close(struct kargus_bpf_context *ctx);

#ifdef __cplusplus
}
#endif

#endif /* __KARGUS_BPF_SHIM_H__ */
