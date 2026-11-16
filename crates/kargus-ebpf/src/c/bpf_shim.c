#include "bpf_shim.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdint.h>
#include <limits.h>

#if defined(__linux__)
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <sys/stat.h>

struct kargus_bpf_context {
    struct bpf_object *obj;
    struct bpf_link *links[KARGUS_HOOK_COUNT];
    struct ring_buffer *rb;
    int events_map_fd;
    int denied_cgroups_map_fd;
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

static const char *const g_hook_names[KARGUS_HOOK_COUNT] = {
    "kargus_bprm_check_security",
    "kargus_socket_connect",
    "kargus_file_open",
    "kargus_sched_process_fork",
    "kargus_sched_process_exit",
    "kargus_mmap_file"
};

static const char *const g_link_pin_subpaths[KARGUS_HOOK_COUNT] = {
    "kargus_lsm_link",
    "kargus_lsm_socket_link",
    "kargus_lsm_file_link",
    "kargus_sched_fork_link",
    "kargus_sched_exit_link",
    "kargus_lsm_mmap_link"
};

struct kargus_bpf_context *kargus_bpf_init_exec_only_no_pins(const char *obj_path) {
    if (!obj_path || !obj_path[0]) {
        errno = EINVAL;
        return NULL;
    }

    struct kargus_bpf_context *kctx = calloc(1, sizeof(*kctx));
    if (!kctx) return NULL;
    kctx->events_map_fd = -1;
    kctx->denied_cgroups_map_fd = -1;
    kctx->drops_map_fd = -1;
    kctx->obj = bpf_object__open_file(obj_path, NULL);
    if (!kctx->obj) {
        free(kctx);
        return NULL;
    }

    struct bpf_program *prog;
    struct bpf_program *exec_prog = NULL;
    bpf_object__for_each_program(prog, kctx->obj) {
        const char *name = bpf_program__name(prog);
        bool is_exec = name && strcmp(name, "kargus_bprm_check_security") == 0;
        if (bpf_program__set_autoload(prog, is_exec) < 0) goto rollback;
        if (is_exec) {
            const char *section = bpf_program__section_name(prog);
            if (exec_prog || !section || strcmp(section, "lsm/bprm_check_security") != 0 ||
                bpf_program__type(prog) != BPF_PROG_TYPE_LSM) {
                errno = EINVAL;
                goto rollback;
            }
            exec_prog = prog;
        }
    }
    if (!exec_prog) {
        errno = EINVAL;
        goto rollback;
    }

    /* ELF map pin paths can cause automatic reuse/pinning during object load. */
    struct bpf_map *map;
    bpf_object__for_each_map(map, kctx->obj) {
        if (bpf_map__set_pin_path(map, NULL) < 0 || bpf_map__pin_path(map)) goto rollback;
    }
    if (bpf_object__load(kctx->obj) < 0) goto rollback;

    kctx->events_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_events");
    kctx->drops_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_drops");
    if (kctx->events_map_fd < 0 || kctx->drops_map_fd < 0) goto rollback;

    kctx->links[KARGUS_HOOK_BPRM_EXEC] = bpf_program__attach(exec_prog);
    if (!kctx->links[KARGUS_HOOK_BPRM_EXEC]) goto rollback;
    kctx->rb = ring_buffer__new(kctx->events_map_fd, internal_sample_fn, kctx, NULL);
    if (!kctx->rb) goto rollback;
    return kctx;

rollback:
    if (kctx->links[KARGUS_HOOK_BPRM_EXEC]) bpf_link__destroy(kctx->links[KARGUS_HOOK_BPRM_EXEC]);
    bpf_object__close(kctx->obj);
    free(kctx);
    return NULL;
}

struct kargus_bpf_context *kargus_bpf_init_with_pins(const char *obj_path, const char *pin_dir) {
    libbpf_set_print(libbpf_print_fn);

    struct kargus_bpf_context *kctx = (struct kargus_bpf_context *)calloc(1, sizeof(*kctx));
    if (!kctx) return NULL;

    kctx->obj = bpf_object__open_file(obj_path, NULL);
    if (!kctx->obj) {
        free(kctx);
        return NULL;
    }

    /* Legacy task LSM programs remain source-compatible but do not provide
     * initialized child identity or process-group exit observation. */
    struct bpf_program *legacy;
    bpf_object__for_each_program(legacy, kctx->obj) {
        const char *name = bpf_program__name(legacy);
        if (name && (!strcmp(name, "kargus_task_alloc") || !strcmp(name, "kargus_task_free"))) {
            if (bpf_program__set_autoload(legacy, false) < 0) {
                bpf_object__close(kctx->obj);
                free(kctx);
                return NULL;
            }
        }
    }
    if (bpf_object__load(kctx->obj) < 0) {
        bpf_object__close(kctx->obj);
        free(kctx);
        return NULL;
    }

    /* Attach all 3 LSM programs atomically (VULN-01, ADR-0015) */
    for (int i = 0; i < KARGUS_HOOK_COUNT; i++) {
        struct bpf_program *prog = bpf_object__find_program_by_name(kctx->obj, g_hook_names[i]);
        if (!prog) {
            fprintf(stderr, "[BPF-SHIM] Required LSM hook program '%s' not found in object\n", g_hook_names[i]);
            goto rollback;
        }
        kctx->links[i] = bpf_program__attach(prog);
        if (!kctx->links[i]) {
            fprintf(stderr, "[BPF-SHIM] Failed to attach LSM hook '%s': %s\n", g_hook_names[i], strerror(errno));
            goto rollback;
        }
    }

    kctx->events_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_events");
    kctx->denied_cgroups_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_denied_cgroups");
    kctx->drops_map_fd = bpf_object__find_map_fd_by_name(kctx->obj, "kargus_drops");

    /* Default pin directory resolution: check explicit, env, or default /sys/fs/bpf/kargus */
    const char *resolved_pin_dir = pin_dir;
    if (!resolved_pin_dir) {
        resolved_pin_dir = getenv("KARGUS_BPF_PIN_DIR");
    }
    if (!resolved_pin_dir) {
        struct stat st;
        if (stat("/sys/fs/bpf/kargus", &st) == 0 && S_ISDIR(st.st_mode)) {
            resolved_pin_dir = "/sys/fs/bpf/kargus";
        }
    }

    /* Perform atomic bpffs pinning if pin directory is available (VULN-17) */
    if (resolved_pin_dir) {
        char pin_path[512];

        // 1. Pin kargus_denied_cgroups map (required by Zone 3E PEP BpfLsmKernelBackend)
        snprintf(pin_path, sizeof(pin_path), "%s/kargus_denied_cgroups_v2", resolved_pin_dir);
        unlink(pin_path); // Remove stale pin to prevent -EEXIST
        struct bpf_map *denied_map = bpf_object__find_map_by_name(kctx->obj, "kargus_denied_cgroups");
        if (denied_map) {
            if (bpf_map__pin(denied_map, pin_path) < 0) {
                fprintf(stderr, "[BPF-SHIM] Warning: Failed to pin denied_cgroups to '%s': %s\n", pin_path, strerror(errno));
            }
        }

        // 2. Pin LSM links for persistent verified attachment
        for (int i = 0; i < KARGUS_HOOK_COUNT; i++) {
            snprintf(pin_path, sizeof(pin_path), "%s/%s", resolved_pin_dir, g_link_pin_subpaths[i]);
            unlink(pin_path);
            if (kctx->links[i] && bpf_link__pin(kctx->links[i], pin_path) < 0) {
                fprintf(stderr, "[BPF-SHIM] Warning: Failed to pin link '%s': %s\n", pin_path, strerror(errno));
            }
        }
    }

    kctx->rb = ring_buffer__new(kctx->events_map_fd, internal_sample_fn, kctx, NULL);
    if (!kctx->rb) {
        goto rollback;
    }

    return kctx;

rollback:
    for (int i = 0; i < KARGUS_HOOK_COUNT; i++) {
        if (kctx->links[i]) {
            if (bpf_link__pin_path(kctx->links[i]) && bpf_link__unpin(kctx->links[i]) < 0) {
                fprintf(stderr, "[BPF-SHIM] Rollback could not unpin owned link '%s': %s\n",
                        g_link_pin_subpaths[i], strerror(errno));
            }
            bpf_link__destroy(kctx->links[i]);
            kctx->links[i] = NULL;
        }
    }
    if (kctx->obj) bpf_object__close(kctx->obj);
    free(kctx);
    return NULL;
}

struct kargus_bpf_context *kargus_bpf_init(const char *obj_path) {
    return kargus_bpf_init_with_pins(obj_path, NULL);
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

int kargus_bpf_quiesce(struct kargus_bpf_context *ctx) {
    if (!ctx) return -EINVAL;
    int first_error = 0;
    for (int i = 0; i < KARGUS_HOOK_COUNT; i++) {
        struct bpf_link *link = ctx->links[i];
        if (!link) continue;
        if (bpf_link__pin_path(link) && bpf_link__unpin(link) < 0) {
            int error = errno > 0 ? errno : EIO;
            if (!first_error) first_error = -error;
            continue;
        }
        int result = bpf_link__destroy(link);
        ctx->links[i] = NULL;
        if (result < 0 && !first_error) first_error = result;
    }
    return first_error;
}

int kargus_bpf_get_drops_checked(struct kargus_bpf_context *ctx, unsigned long long *out) {
    if (!ctx || !out) return -EINVAL;
    if (ctx->drops_map_fd < 0) return -ENOENT;
    int num_cpus = libbpf_num_possible_cpus();
    if (num_cpus < 0) return num_cpus;
    if (num_cpus == 0) return -EINVAL;
    size_t cpu_count = (size_t)num_cpus;
    if (cpu_count > SIZE_MAX / sizeof(struct kargus_drop_stats)) return -EOVERFLOW;

    struct kargus_drop_stats *stats = (struct kargus_drop_stats *)calloc(cpu_count, sizeof(*stats));
    if (!stats) return -ENOMEM;

    unsigned int key = 0;
    unsigned long long sum = 0;
    if (bpf_map_lookup_elem(ctx->drops_map_fd, &key, stats) != 0) {
        int error = errno > 0 ? errno : EIO;
        free(stats);
        return -error;
    }
    for (int i = 0; i < num_cpus; i++) {
        if (stats[i].total_drops > ULLONG_MAX - sum) {
            free(stats);
            return -EOVERFLOW;
        }
        sum += stats[i].total_drops;
    }
    free(stats);
    *out = sum;
    return 0;
}

unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx) {
    unsigned long long sum = 0;
    /* Compatibility only: callers needing a measurement must use checked API. */
    if (kargus_bpf_get_drops_checked(ctx, &sum) != 0) return 0;
    return sum;
}

int kargus_bpf_get_denied_map_fd(struct kargus_bpf_context *ctx) {
    if (!ctx) return -EINVAL;
    return ctx->denied_cgroups_map_fd;
}

void kargus_bpf_close(struct kargus_bpf_context *ctx) {
    if (!ctx) return;
    if (ctx->rb) ring_buffer__free(ctx->rb);
    for (int i = 0; i < KARGUS_HOOK_COUNT; i++) {
        if (ctx->links[i]) bpf_link__destroy(ctx->links[i]);
    }
    if (ctx->obj) bpf_object__close(ctx->obj);
    free(ctx);
}
#else
struct kargus_bpf_context { int stub; };
struct kargus_bpf_context *kargus_bpf_init_exec_only_no_pins(const char *obj_path) { (void)obj_path; errno = ENOTSUP; return NULL; }
struct kargus_bpf_context *kargus_bpf_init(const char *obj_path) { (void)obj_path; return NULL; }
struct kargus_bpf_context *kargus_bpf_init_with_pins(const char *obj_path, const char *pin_dir) { (void)obj_path; (void)pin_dir; return NULL; }
void kargus_bpf_set_callback(struct kargus_bpf_context *ctx, kargus_sample_cb cb, void *cb_ctx) { (void)ctx; (void)cb; (void)cb_ctx; }
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms) { (void)ctx; (void)timeout_ms; return 0; }
int kargus_bpf_consume(struct kargus_bpf_context *ctx) { (void)ctx; return 0; }
int kargus_bpf_quiesce(struct kargus_bpf_context *ctx) { (void)ctx; return -ENOTSUP; }
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx) { (void)ctx; return 0; }
int kargus_bpf_get_drops_checked(struct kargus_bpf_context *ctx, unsigned long long *out) { (void)ctx; (void)out; return -ENOTSUP; }
int kargus_bpf_get_denied_map_fd(struct kargus_bpf_context *ctx) { (void)ctx; return -1; }
void kargus_bpf_close(struct kargus_bpf_context *ctx) { (void)ctx; }
#endif

