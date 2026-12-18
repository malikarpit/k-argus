"""Execute the actual Linux shim against fake libbpf; never call the kernel.

The fake models object/program/map ownership and load-time auto-pinning. Its
assertions describe the permitted effects independently of the initializer.
This is a host contract oracle, not Linux SDK, verifier or attachment evidence.
"""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CLANG = "/usr/bin/clang"
HEADER = r"""
#ifndef TEST_LIBBPF_H
#define TEST_LIBBPF_H
#include <stdbool.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>
enum libbpf_print_level { LIBBPF_WARN, LIBBPF_INFO, LIBBPF_DEBUG };
enum bpf_prog_type { BPF_PROG_TYPE_UNSPEC, BPF_PROG_TYPE_LSM = 29 };
struct bpf_object; struct bpf_program; struct bpf_map;
struct bpf_link; struct ring_buffer;
struct bpf_object_open_opts; struct ring_buffer_opts;
typedef int (*libbpf_print_fn_t)(enum libbpf_print_level, const char *, va_list);
libbpf_print_fn_t libbpf_set_print(libbpf_print_fn_t fn);
struct bpf_object *bpf_object__open_file(const char *, const struct bpf_object_open_opts *);
int bpf_object__load(struct bpf_object *);
void bpf_object__close(struct bpf_object *);
struct bpf_program *bpf_object__next_program(const struct bpf_object *, struct bpf_program *);
#define bpf_object__for_each_program(p, o) \
 for ((p)=bpf_object__next_program((o),NULL); (p); (p)=bpf_object__next_program((o),(p)))
struct bpf_program *bpf_object__find_program_by_name(const struct bpf_object *, const char *);
const char *bpf_program__name(const struct bpf_program *);
const char *bpf_program__section_name(const struct bpf_program *);
enum bpf_prog_type bpf_program__type(const struct bpf_program *);
int bpf_program__set_autoload(struct bpf_program *, bool);
struct bpf_link *bpf_program__attach(const struct bpf_program *);
int bpf_link__destroy(struct bpf_link *);
int bpf_link__pin(struct bpf_link *, const char *);
const char *bpf_link__pin_path(const struct bpf_link *);
int bpf_link__unpin(struct bpf_link *);
struct bpf_map *bpf_object__next_map(const struct bpf_object *, const struct bpf_map *);
#define bpf_object__for_each_map(m, o) \
 for ((m)=bpf_object__next_map((o),NULL); (m); (m)=bpf_object__next_map((o),(m)))
struct bpf_map *bpf_object__find_map_by_name(const struct bpf_object *, const char *);
int bpf_object__find_map_fd_by_name(const struct bpf_object *, const char *);
int bpf_map__set_pin_path(struct bpf_map *, const char *);
const char *bpf_map__pin_path(const struct bpf_map *);
int bpf_map__pin(struct bpf_map *, const char *);
int bpf_map__unpin(struct bpf_map *, const char *);
struct ring_buffer *ring_buffer__new(int, int (*)(void *,void *,size_t), void *, const struct ring_buffer_opts *);
void ring_buffer__free(struct ring_buffer *);
int ring_buffer__poll(struct ring_buffer *, int);
int ring_buffer__consume(struct ring_buffer *);
int libbpf_num_possible_cpus(void);
int bpf_map_lookup_elem(int, const void *, void *);
#endif
"""
HARNESS = r"""
#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <bpf/libbpf.h>
#include "bpf_shim.h"

/* The host oracle compiles the Linux branch but never opens a pin. */
#ifndef O_PATH
#define O_PATH 0
#endif
/* Deliberately declared here so the pre-patch run reaches a missing-symbol RED. */
extern struct kargus_bpf_context *kargus_bpf_init_exec_only_no_pins(const char *);
static const char *scenario;
static bool legacy;
static int opened, loaded, closed, attached, destroyed, rings, freed, cleared;
static int pins, unpins, unlinks, env_reads, stats;
struct bpf_program { const char *name, *section; enum bpf_prog_type type; bool autoload, configured; };
struct bpf_map { const char *name, *pin; bool configured; };
struct bpf_object { int unused; };
struct bpf_link { int index; bool live; };
struct ring_buffer { int unused; };
static struct bpf_object object;
static struct ring_buffer ring;
static struct bpf_link links[9];
static struct bpf_program programs[] = {
 {"kargus_bprm_check_security","lsm/bprm_check_security",BPF_PROG_TYPE_LSM,true,false},
 {"kargus_socket_connect","lsm/socket_connect",BPF_PROG_TYPE_LSM,true,false},
 {"kargus_file_open","lsm/file_open",BPF_PROG_TYPE_LSM,true,false},
 {"kargus_task_alloc","lsm/task_alloc",BPF_PROG_TYPE_LSM,true,false},
 {"unexpected_program","xdp",BPF_PROG_TYPE_UNSPEC,true,false},
 {"kargus_sched_process_fork","raw_tp/sched_process_fork",BPF_PROG_TYPE_UNSPEC,true,false},
 {"kargus_sched_process_exit","raw_tp/sched_process_exit",BPF_PROG_TYPE_UNSPEC,true,false},
 {"kargus_task_free","lsm/task_free",BPF_PROG_TYPE_LSM,true,false},
 {"kargus_mmap_file","lsm/mmap_file",BPF_PROG_TYPE_LSM,true,false}
};
static struct bpf_map maps[] = {
 {"kargus_events", "/unexpected/events",false},
 {"kargus_denied_cgroups", "/unexpected/policy",false},
 {"kargus_drops", NULL,false},
 {"unknown_autopinned_map", "/unexpected/unknown",false}
};
static bool is_case(const char *name) { return strcmp(scenario,name)==0; }
libbpf_print_fn_t libbpf_set_print(libbpf_print_fn_t fn) { (void)fn; return NULL; }
struct bpf_object *bpf_object__open_file(const char *path, const struct bpf_object_open_opts *opts) {
 assert(path && strcmp(path,"owned-object")==0 && !opts); opened++;
 return is_case("open_fail") ? NULL : &object;
}
struct bpf_program *bpf_object__next_program(const struct bpf_object *o, struct bpf_program *p) {
 assert(o==&object); size_t i=p ? (size_t)(p-programs)+1 : 0;
 return i<9 ? &programs[i] : NULL;
}
const char *bpf_program__name(const struct bpf_program *p) { return p->name; }
const char *bpf_program__section_name(const struct bpf_program *p) { return p->section; }
enum bpf_prog_type bpf_program__type(const struct bpf_program *p) { return p->type; }
int bpf_program__set_autoload(struct bpf_program *p, bool enable) {
 assert(!loaded); p->configured=true;
 if (is_case("autoload_fail") && p==&programs[4]) return -1;
 p->autoload=enable; return 0;
}
struct bpf_map *bpf_object__next_map(const struct bpf_object *o, const struct bpf_map *m) {
 assert(o==&object); size_t i=m ? (size_t)(m-maps)+1 : 0;
 return i<4 ? &maps[i] : NULL;
}
int bpf_map__set_pin_path(struct bpf_map *m, const char *path) {
 assert(!loaded && !path); cleared++; m->configured=true;
 if (is_case("unknown_map_clear_fail") && m==&maps[3]) return -1;
 if (!is_case("unknown_map_stays_pinned") || m!=&maps[3]) m->pin=NULL;
 return 0;
}
const char *bpf_map__pin_path(const struct bpf_map *m) { return m->pin; }
int bpf_object__load(struct bpf_object *o) {
 assert(o==&object);
 if (!legacy) {
  for (int i=0;i<9;i++) assert(programs[i].configured && programs[i].autoload==(i==0));
  for (int i=0;i<4;i++) assert(maps[i].configured && !maps[i].pin);
  assert(cleared==4); /* Including the unrecognized ELF auto-pin map. */
 }
 loaded++; return is_case("load_fail") ? -1 : 0;
}
struct bpf_program *bpf_object__find_program_by_name(const struct bpf_object *o,const char *n) {
 assert(o==&object); for (int i=0;i<9;i++) if (strcmp(programs[i].name,n)==0) return &programs[i];
 return NULL;
}
struct bpf_link *bpf_program__attach(const struct bpf_program *p) {
 assert(loaded==1); int i=(int)(p-programs); assert(legacy ? (i<3 || i==5 || i==6 || i==8) : i==0);
 attached++; if (is_case("attach_fail")) return NULL;
 links[i].index=i; links[i].live=true; return &links[i];
}
int bpf_link__destroy(struct bpf_link *l) { assert(l->live); l->live=false; destroyed++; return 0; }
const char *bpf_link__pin_path(const struct bpf_link *l) { assert(l && l->live); return NULL; }
int bpf_link__unpin(struct bpf_link *l) { assert(l && l->live); unpins++; return 0; }
void bpf_object__close(struct bpf_object *o) { assert(o==&object); closed++; assert(closed==1); }
int bpf_object__find_map_fd_by_name(const struct bpf_object *o,const char *n) {
 assert(o==&object && loaded);
 if (strcmp(n,"kargus_events")==0) return is_case("events_missing") ? -1 : 10;
 if (strcmp(n,"kargus_drops")==0) return is_case("drops_missing") ? -1 : 12;
 assert(legacy && strcmp(n,"kargus_denied_cgroups")==0); return 11;
}
struct bpf_map *bpf_object__find_map_by_name(const struct bpf_object *o,const char *n) {
 assert(o==&object); for (int i=0;i<4;i++) if (strcmp(maps[i].name,n)==0) return &maps[i];
 return NULL;
}
struct ring_buffer *ring_buffer__new(int fd,int (*cb)(void *,void *,size_t),void *ctx,const struct ring_buffer_opts *opts) {
 assert(fd==10 && cb && ctx && !opts); assert(attached==(legacy?6:1));
 if (is_case("ring_fail")) return NULL; rings++; return &ring;
}
void ring_buffer__free(struct ring_buffer *r) { assert(r==&ring && rings==1); freed++; }
int ring_buffer__poll(struct ring_buffer *r,int timeout) { assert(r==&ring && timeout==1); return 0; }
int ring_buffer__consume(struct ring_buffer *r) { assert(r==&ring); return 0; }
int libbpf_num_possible_cpus(void) { return 1; }
int bpf_map_lookup_elem(int fd,const void *k,void *v) {
 (void)k;
 if (is_case("quiesce")) {
  assert(fd==12); unsigned long long *drop=(unsigned long long *)v;
  drop[0]=0; drop[1]=0; return 0;
 }
 (void)v; return -1;
}
int bpf_map__pin(struct bpf_map *m,const char *p) { (void)m;(void)p;pins++;return 0; }
int bpf_map__unpin(struct bpf_map *m,const char *p) { (void)m;(void)p;abort(); }
int bpf_link__pin(struct bpf_link *l,const char *p) { (void)l;(void)p;pins++;return 0; }
/* Intercept legacy libc effects too; the process cannot touch shared pin paths. */
char *fake_getenv(const char *name) { assert(strcmp(name,"KARGUS_BPF_PIN_DIR")==0);env_reads++;return NULL; }
int fake_stat(const char *p,struct stat *s) { (void)p;(void)s;stats++;return -1; }
int fake_unlink(const char *p) { (void)p;unlinks++;return 0; }
void *fake_calloc(size_t count,size_t size) {
 return is_case("alloc_fail") ? NULL : calloc(count,size);
}
#define getenv fake_getenv
#define stat(path, buf) fake_stat(path, buf)
#define unlink fake_unlink
#define calloc fake_calloc
#include SHIM_SOURCE
#undef getenv
#undef stat
#undef unlink
#undef calloc
int main(int argc,char **argv) {
 assert(argc==2);scenario=argv[1];legacy=is_case("legacy");
 if (is_case("absent_exec")) programs[0].name="missing";
 if (is_case("wrong_section")) programs[0].section="lsm/file_open";
 if (is_case("missing_section")) programs[0].section=NULL;
 if (is_case("wrong_type")) programs[0].type=BPF_PROG_TYPE_UNSPEC;
 if (is_case("duplicate_exec")) programs[4]=programs[0];
 if (is_case("exec_initially_disabled")) programs[0].autoload=false;
 struct kargus_bpf_context *ctx=legacy ? kargus_bpf_init_with_pins("owned-object",NULL) :
   kargus_bpf_init_exec_only_no_pins(is_case("null_path") ? NULL : is_case("empty_path") ? "" : "owned-object");
 bool success=is_case("success") || is_case("exec_initially_disabled") || is_case("quiesce") || legacy;
 assert((ctx!=NULL)==success);
 if (ctx) {
  assert(kargus_bpf_get_denied_map_fd(ctx)==(legacy?11:-1));
  if (is_case("quiesce")) {
   unsigned long long drops=999;
   assert(kargus_bpf_quiesce(ctx)==0 && destroyed==attached);
   assert(kargus_bpf_quiesce(ctx)==0 && destroyed==attached);
   assert(kargus_bpf_consume(ctx)==0 && kargus_bpf_poll(ctx,1)==0);
   assert(kargus_bpf_get_drops_checked(ctx,&drops)==0 && drops==0);
   assert(rings==1 && freed==0 && closed==0);
  }
  assert(kargus_bpf_consume(ctx)==0 && kargus_bpf_poll(ctx,1)==0);
  kargus_bpf_close(ctx);
 }
 assert(closed==(opened && !is_case("open_fail") ? 1 : 0));
 assert(destroyed==(attached && !is_case("attach_fail") ? attached : 0));
 assert(freed==rings);
 assert(!pins && !unpins && !unlinks);
 assert(legacy ? env_reads==1 && stats==1 : !env_reads && !stats);
 if (success) assert(loaded==1 && attached==(legacy?6:1) && rings==1);
 if (is_case("absent_exec") || is_case("wrong_section") || is_case("missing_section") ||
     is_case("wrong_type") || is_case("duplicate_exec") || is_case("autoload_fail") ||
     is_case("unknown_map_clear_fail") || is_case("unknown_map_stays_pinned")) assert(!loaded && !attached);
 puts("HOST_STUB_CONTRACT_PASS");return 0;
}
"""


class ExecOnlyInitializerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.owned = tempfile.TemporaryDirectory(prefix="kargus-exec-init-")
        cls.addClassCleanup(cls.owned.cleanup)
        root = Path(cls.owned.name)
        (root / "bpf").mkdir()
        (root / "bpf/libbpf.h").write_text(HEADER)
        (root / "bpf/bpf.h").write_text('#include "libbpf.h"\n')
        source = root / "oracle.c"
        source.write_text(HARNESS)
        cls.binary = root / "oracle"
        command = [CLANG, "-std=c11", "-D_GNU_SOURCE", "-D__linux__", "-Wall", "-Wextra", "-Werror",
                   "-I" + str(root), "-I" + str(ROOT / "crates/kargus-ebpf/src/c"),
                   "-DSHIM_SOURCE=" + json.dumps(str(ROOT / "crates/kargus-ebpf/src/c/bpf_shim.c")),
                   str(source), "-o", str(cls.binary)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError("Actual Linux-branch host oracle did not compile/link:\n" + result.stderr)
        cls.stub_source = root / "unsupported.c"
        cls.stub_source.write_text('#include <assert.h>\n#include <errno.h>\n#include '
                                  + json.dumps(str(ROOT / "crates/kargus-ebpf/src/c/bpf_shim.c"))
                                  + '\nint main(void) { errno=0; assert(!kargus_bpf_init_exec_only_no_pins("x")); '
                                    'assert(errno==ENOTSUP); return 0; }\n')
        cls.stub_binary = root / "unsupported"
        result = subprocess.run([CLANG, "-std=c11", "-U__linux__", "-Wall", "-Wextra", "-Werror",
                                 str(cls.stub_source), "-o", str(cls.stub_binary)],
                                capture_output=True, text=True, timeout=30)
        if result.returncode:
            raise RuntimeError("Non-Linux initializer oracle did not compile/link:\n" + result.stderr)
        total = sum(p.stat().st_size for p in root.rglob("*") if p.is_file())
        if total > 64 * 1024 * 1024:
            raise RuntimeError("Host oracle exceeded 64MiB scratch budget")
        print(f"HOST_STUB_SCRATCH_BYTES={total}")

    def test_selective_no_pin_success_and_failure_cleanup(self):
        for scenario in ["success", "exec_initially_disabled", "quiesce", "null_path", "empty_path",
                         "alloc_fail", "open_fail", "absent_exec",
                         "wrong_section", "missing_section", "wrong_type", "duplicate_exec",
                         "autoload_fail", "unknown_map_clear_fail", "unknown_map_stays_pinned",
                         "load_fail", "attach_fail", "events_missing", "drops_missing", "ring_fail"]:
            with self.subTest(scenario=scenario):
                result = subprocess.run([str(self.binary), scenario], capture_output=True,
                                        text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.strip(), "HOST_STUB_CONTRACT_PASS")

    def test_full_hook_positive_control(self):
        result = subprocess.run([str(self.binary), "legacy"], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_non_linux_initializer_refuses(self):
        result = subprocess.run([str(self.stub_binary)], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
