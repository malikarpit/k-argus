#include "bpf_shim.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>

#if defined(__linux__)
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

struct kargus_bpf_context {
    struct bpf_object *obj;
    struct bpf_link *link;
    struct ring_buffer *rb;
    int events_map_fd;
    int drops_map_fd;
    kargus_sample_cb cb;
    void *cb_ctx;
};

struct kargus_drop_stats {
    unsigned long long total_drops;
    unsigned long long last_drop_ns;
};

static int internal_sample_fn(void *ctx, void *data, size_t size) {
    struct kargus_bpf_context *kctx = (struct kargus_bpf_context *)ctx;
    if (kctx && kctx->cb) {
        return kctx->cb(kctx->cb_ctx, data, size);
    }
    return 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args) {
    if (level == LIBBPF_DEBUG) return 0;
    return vfprintf(stderr, format, args);
}

struct kargus_bpf_context *kargus_bpf_init(const char *obj_path) {
    libbpf_set_print(libbpf_print_fn);

    struct kargus_bpf_context *kctx = (struct kargus_bpf_context *)calloc(1, sizeof(*kctx));
    if (!kctx) return NULL;

    kctx->obj = bpf_object__open_file(obj_path, NULL);
    if (!kctx->obj) {
        free(kctx);
        return NULL;
    }

    if (bpf_object__load(kctx->obj) < 0) {
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    struct bpf_program *prog = bpf_object__find_program_by_name(kctx->obj, "kargus_bprm_check_security");
    if (!prog) {
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    kctx->link = bpf_program__attach(prog);
    if (!kctx->link) {
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    kctx->events_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_events");
    kctx->drops_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_drops");

    kctx->rb = ring_buffer__new(kctx->events_map_fd, internal_sample_fn, kctx, NULL);
    if (!kctx->rb) {
        bpf_link__destroy(kctx->link);
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    return kctx;
}

void kargus_bpf_set_callback(struct kargus_bpf_context *ctx, kargus_sample_cb cb, void *cb_ctx) {
    if (!ctx) return;
    ctx->cb = cb;
    ctx->cb_ctx = cb_ctx;
}

int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms) {
    if (!ctx || !ctx->rb) return -EINVAL;
    return ring_buffer__poll(ctx->rb, timeout_ms);
}

int kargus_bpf_consume(struct kargus_bpf_context *ctx) {
    if (!ctx || !ctx->rb) return -EINVAL;
    return ring_buffer__consume(ctx->rb);
}

unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx) {
    if (!ctx || ctx->drops_map_fd < 0) return 0;
    int num_cpus = libbpf_num_possible_cpus();
    if (num_cpus <= 0) return 0;

    struct kargus_drop_stats *stats = (struct kargus_drop_stats *)calloc(num_cpus, sizeof(*stats));
    if (!stats) return 0;

    unsigned int key = 0;
    unsigned long long sum = 0;
    if (bpf_map_lookup_elem(ctx->drops_map_fd, &key, stats) == 0) {
        for (int i = 0; i < num_cpus; i++) {
            sum += stats[i].total_drops;
        }
    }
    free(stats);
    return sum;
}

void kargus_bpf_close(struct kargus_bpf_context *ctx) {
    if (!ctx) return;
    if (ctx->rb) ring_buffer__free(ctx->rb);
    if (ctx->link) bpf_link__destroy(ctx->link);
    if (ctx->obj) bpf_object__close(ctx->obj);
    free(ctx);
}
#else
struct kargus_bpf_context { int stub; };
struct kargus_bpf_context *kargus_bpf_init(const char *obj_path) { (void)obj_path; return NULL; }
void kargus_bpf_set_callback(struct kargus_bpf_context *ctx, kargus_sample_cb cb, void *cb_ctx) { (void)ctx; (void)cb; (void)cb_ctx; }
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms) { (void)ctx; (void)timeout_ms; return 0; }
int kargus_bpf_consume(struct kargus_bpf_context *ctx) { (void)ctx; return 0; }
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx) { (void)ctx; return 0; }
void kargus_bpf_close(struct kargus_bpf_context *ctx) { (void)ctx; }
#endif
