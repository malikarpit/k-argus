#ifndef __KARGUS_BPF_SHIM_H__
#define __KARGUS_BPF_SHIM_H__

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kargus_bpf_context;

/* LSM Hook Enumeration conforming to ADR-0015 & Cilium/Tetragon multi-hook lifecycle */
enum kargus_lsm_hook_idx {
    KARGUS_HOOK_BPRM_EXEC = 0,
    KARGUS_HOOK_SOCKET_CONNECT = 1,
    KARGUS_HOOK_FILE_OPEN = 2,
    KARGUS_HOOK_COUNT = 3
};

/* Callback signature: returns 0 on success, negative on error */
typedef int (*kargus_sample_cb)(void *ctx, const void *data, size_t size);

/* Lifecycle management */
struct kargus_bpf_context *kargus_bpf_init(const char *obj_path);
struct kargus_bpf_context *kargus_bpf_init_with_pins(const char *obj_path, const char *pin_dir);
void kargus_bpf_set_callback(struct kargus_bpf_context *ctx, kargus_sample_cb cb, void *cb_ctx);
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms);
int kargus_bpf_consume(struct kargus_bpf_context *ctx);
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx);
int kargus_bpf_get_denied_map_fd(struct kargus_bpf_context *ctx);
void kargus_bpf_close(struct kargus_bpf_context *ctx);

#ifdef __cplusplus
}
#endif

#endif /* __KARGUS_BPF_SHIM_H__ */

