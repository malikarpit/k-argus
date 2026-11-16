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
    KARGUS_HOOK_SCHED_FORK = 3,
    KARGUS_HOOK_SCHED_EXIT = 4,
    KARGUS_HOOK_MMAP_FILE = 5,
    KARGUS_HOOK_COUNT = 6
};

/* Callback signature: returns 0 on success, negative on error */
typedef int (*kargus_sample_cb)(void *ctx, const void *data, size_t size);

/* Lifecycle management */
/* Opt-in diagnostic profile: one exec hook, no explicit or ELF automatic pins.
 * Owns its link/object until close; never exposes the denial map descriptor.
 * Requires libbpf >= 1.3 APIs on Linux; other hosts return NULL/ENOTSUP.
 * This still requires privilege and affects the guest-wide exec hook.
 */
struct kargus_bpf_context *kargus_bpf_init_exec_only_no_pins(const char *obj_path);
struct kargus_bpf_context *kargus_bpf_init(const char *obj_path);
struct kargus_bpf_context *kargus_bpf_init_with_pins(const char *obj_path, const char *pin_dir);
void kargus_bpf_set_callback(struct kargus_bpf_context *ctx, kargus_sample_cb cb, void *cb_ctx);
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms);
int kargus_bpf_consume(struct kargus_bpf_context *ctx);
int kargus_bpf_quiesce(struct kargus_bpf_context *ctx);
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx);
/* Checked measurement: 0 on success, negative errno on unavailable/error.
 * Writes *out only on success, including a genuinely measured zero.
 * The legacy get_drops ABI above remains ambiguous and cannot qualify loss.
 */
int kargus_bpf_get_drops_checked(struct kargus_bpf_context *ctx, unsigned long long *out);
int kargus_bpf_get_denied_map_fd(struct kargus_bpf_context *ctx);
void kargus_bpf_close(struct kargus_bpf_context *ctx);

#ifdef __cplusplus
}
#endif

#endif /* __KARGUS_BPF_SHIM_H__ */

