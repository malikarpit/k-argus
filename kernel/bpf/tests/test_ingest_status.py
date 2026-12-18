"""Host C status controls using actual production Linux C + fake libbpf only.
No kernel/native SDK qualification. Checked API discovery falls back to the
actual legacy query solely to reproduce its pre-repair error-as-zero behavior.
"""
import ctypes
import json
from pathlib import Path
import os
import re
import selectors
import subprocess
import tempfile
import time
import unittest
import shutil
import hashlib

ROOT=Path(__file__).resolve().parents[3]
HEADER='\n#ifndef TEST_LIBBPF_H\n#define TEST_LIBBPF_H\n#include <stdbool.h>\n#include <stdarg.h>\n#include <stddef.h>\n#include <string.h>\nenum libbpf_print_level { LIBBPF_WARN, LIBBPF_INFO, LIBBPF_DEBUG };\nenum bpf_prog_type { BPF_PROG_TYPE_UNSPEC, BPF_PROG_TYPE_LSM = 29 };\nstruct bpf_object; struct bpf_program; struct bpf_map;\nstruct bpf_link; struct ring_buffer;\nstruct bpf_object_open_opts; struct ring_buffer_opts;\ntypedef int (*libbpf_print_fn_t)(enum libbpf_print_level, const char *, va_list);\nlibbpf_print_fn_t libbpf_set_print(libbpf_print_fn_t fn);\nstruct bpf_object *bpf_object__open_file(const char *, const struct bpf_object_open_opts *);\nint bpf_object__load(struct bpf_object *);\nvoid bpf_object__close(struct bpf_object *);\nstruct bpf_program *bpf_object__next_program(const struct bpf_object *, struct bpf_program *);\n#define bpf_object__for_each_program(p, o) \\\n for ((p)=bpf_object__next_program((o),NULL); (p); (p)=bpf_object__next_program((o),(p)))\nstruct bpf_program *bpf_object__find_program_by_name(const struct bpf_object *, const char *);\nconst char *bpf_program__name(const struct bpf_program *);\nconst char *bpf_program__section_name(const struct bpf_program *);\nenum bpf_prog_type bpf_program__type(const struct bpf_program *);\nint bpf_program__set_autoload(struct bpf_program *, bool);\nstruct bpf_link *bpf_program__attach(const struct bpf_program *);\nint bpf_link__destroy(struct bpf_link *);\nint bpf_link__pin(struct bpf_link *, const char *);\nstruct bpf_map *bpf_object__next_map(const struct bpf_object *, const struct bpf_map *);\n#define bpf_object__for_each_map(m, o) \\\n for ((m)=bpf_object__next_map((o),NULL); (m); (m)=bpf_object__next_map((o),(m)))\nstruct bpf_map *bpf_object__find_map_by_name(const struct bpf_object *, const char *);\nint bpf_object__find_map_fd_by_name(const struct bpf_object *, const char *);\nint bpf_map__set_pin_path(struct bpf_map *, const char *);\nconst char *bpf_map__pin_path(const struct bpf_map *);\nint bpf_map__pin(struct bpf_map *, const char *);\nstruct ring_buffer *ring_buffer__new(int, int (*)(void *,void *,size_t), void *, const struct ring_buffer_opts *);\nvoid ring_buffer__free(struct ring_buffer *);\nint ring_buffer__poll(struct ring_buffer *, int);\nint ring_buffer__consume(struct ring_buffer *);\nint libbpf_num_possible_cpus(void);\nint bpf_map_lookup_elem(int, const void *, void *);\n#endif\n'
HEADER = HEADER.replace(
    "int bpf_link__pin(struct bpf_link *, const char *);\n",
    "int bpf_link__pin(struct bpf_link *, const char *);\n"
    "const char *bpf_link__pin_path(const struct bpf_link *);\n"
    "int bpf_link__unpin(struct bpf_link *);\n"
    "int bpf_map__unpin(struct bpf_map *, const char *);\n",
)
C_SOURCE=r'''
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <bpf/libbpf.h>

/* The host oracle compiles the Linux branch but never opens a pin. */
#ifndef O_PATH
#define O_PATH 0
#endif
static int fault, allocs, frees;
static void *tracked_calloc(size_t n,size_t size) {
    allocs++;
    if(fault==4 || n>8) { errno=ENOMEM; return NULL; }
    return calloc(n,size);
}
static void tracked_free(void *p) { if(p) frees++; free(p); }
#define calloc tracked_calloc
#define free tracked_free
#include "SHIM_PATH"
#undef calloc
#undef free
static struct kargus_bpf_context context;
static int ring_mode, delivered, ring_pending, ring_position, fail_at;
static int receive(void *user,const void *data,size_t size) {
    assert(user==&delivered && data && size==1);delivered++;return -9;
}
void *status_context(int mode) {
    fault=mode;allocs=frees=0;context.drops_map_fd=mode==1?-1:12;
    context.rb=(struct ring_buffer *)(uintptr_t)1;return &context;
}
int status_allocs(void){return allocs;}
int status_frees(void){return frees;}
int libbpf_num_possible_cpus(void){return fault==2?0:fault==3?-EIO:fault==9?INT_MAX:2;}
int bpf_map_lookup_elem(int fd,const void *key,void *value) {
    assert(fd==12 && *(const unsigned int*)key==0);
    if(fault==5){errno=EACCES;return -1;}
    struct kargus_drop_stats *stats=value;
    stats[0].total_drops=fault==6?ULLONG_MAX:fault==8?4:fault==10?4294967301ULL:0;
    stats[1].total_drops=fault==6?1:fault==8?7:fault==10?4294967303ULL:0;return 0;
}
static int drain_fake_ring(void) {
    int count=0;
    while (ring_pending>0) {
        unsigned char data=ring_position++ % 251;
        ring_pending--;
        int error=internal_sample_fn(&context,&data,1);
        if (error<0) return error;
        count++;
    }
    return count;
}
int ring_buffer__consume(struct ring_buffer *r){assert(r==context.rb);if(ring_mode==3)return drain_fake_ring();if(ring_mode==2){unsigned char d=0;return internal_sample_fn(&context,&d,1);}return -7;}
int ring_buffer__poll(struct ring_buffer *r,int timeout){assert(r==context.rb && timeout==3);return ring_mode==3?drain_fake_ring():-8;}
int status_ring(void){ring_mode=0;assert(kargus_bpf_consume(&context)==-7);assert(kargus_bpf_poll(&context,3)==-8);ring_mode=2;delivered=0;kargus_bpf_set_callback(&context,receive,&delivered);assert(kargus_bpf_consume(&context)==-9 && delivered==1);kargus_bpf_set_callback(&context,receive,NULL);assert(context.cb_ctx==NULL);return 1;}
static int receive_batch(void *user,const void *data,size_t size) {
    assert(user==&delivered && size==1 && *(const unsigned char *)data==delivered%251);
    delivered++;
    return delivered==fail_at ? -EINPROGRESS : 0;
}
int status_batch(int mode) {
    ring_mode=3;
    delivered=ring_position=0;
    ring_pending=300;
    fail_at=mode==2 ? 128 : 0;
    kargus_bpf_set_callback(&context,receive_batch,&delivered);
    int count=mode==1 ? kargus_bpf_poll(&context,3) : kargus_bpf_consume(&context);
    int expected=mode==2 ? -EINPROGRESS : 128;
    if (count!=expected) return count;
    assert(delivered==128 && ring_pending==172);
    int next=kargus_bpf_consume(&context);
    if (next!=128) return next;
    assert(delivered==256);
    assert(kargus_bpf_poll(&context,3)==44 && delivered==300);
    assert(kargus_bpf_consume(&context)==0);
    return 1;
}
/* Unused construction/privileged functions must never be reached. */
#define NEVER() do { abort(); } while(0)
libbpf_print_fn_t libbpf_set_print(libbpf_print_fn_t f){(void)f;NEVER();}
struct bpf_object *bpf_object__open_file(const char*p,const struct bpf_object_open_opts*o){(void)p;(void)o;NEVER();}
int bpf_object__load(struct bpf_object*o){(void)o;NEVER();}
void bpf_object__close(struct bpf_object*o){(void)o;NEVER();}
struct bpf_program *bpf_object__next_program(const struct bpf_object*o,struct bpf_program*p){(void)o;(void)p;NEVER();}
struct bpf_program *bpf_object__find_program_by_name(const struct bpf_object*o,const char*n){(void)o;(void)n;NEVER();}
const char *bpf_program__name(const struct bpf_program*p){(void)p;NEVER();}
const char *bpf_program__section_name(const struct bpf_program*p){(void)p;NEVER();}
enum bpf_prog_type bpf_program__type(const struct bpf_program*p){(void)p;NEVER();}
int bpf_program__set_autoload(struct bpf_program*p,bool b){(void)p;(void)b;NEVER();}
struct bpf_link *bpf_program__attach(const struct bpf_program*p){(void)p;NEVER();}
int bpf_link__destroy(struct bpf_link*p){(void)p;NEVER();}
int bpf_link__pin(struct bpf_link*p,const char*n){(void)p;(void)n;NEVER();}
struct bpf_map *bpf_object__next_map(const struct bpf_object*o,const struct bpf_map*m){(void)o;(void)m;NEVER();}
struct bpf_map *bpf_object__find_map_by_name(const struct bpf_object*o,const char*n){(void)o;(void)n;NEVER();}
int bpf_object__find_map_fd_by_name(const struct bpf_object*o,const char*n){(void)o;(void)n;NEVER();}
int bpf_map__set_pin_path(struct bpf_map*m,const char*n){(void)m;(void)n;NEVER();}
const char *bpf_map__pin_path(const struct bpf_map*m){(void)m;NEVER();}
int bpf_map__pin(struct bpf_map*m,const char*n){(void)m;(void)n;NEVER();}
struct ring_buffer *ring_buffer__new(int fd,int(*cb)(void*,void*,size_t),void*c,const struct ring_buffer_opts*o){(void)fd;(void)cb;(void)c;(void)o;NEVER();}
void ring_buffer__free(struct ring_buffer*r){(void)r;NEVER();}
'''
C_SOURCE = C_SOURCE.replace(
    "int bpf_link__pin(struct bpf_link*p,const char*n){(void)p;(void)n;NEVER();}\n",
    "int bpf_link__pin(struct bpf_link*p,const char*n){(void)p;(void)n;NEVER();}\n"
    "const char *bpf_link__pin_path(const struct bpf_link*p){(void)p;NEVER();}\n"
    "int bpf_link__unpin(struct bpf_link*p){(void)p;NEVER();}\n"
    "int bpf_map__unpin(struct bpf_map*m,const char*p){(void)m;(void)p;NEVER();}\n",
)

def bounded(argv,cwd):
    p=subprocess.Popen(argv,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
    sel=selectors.DefaultSelector();data=bytearray();start=time.monotonic()
    try:
        for s in (p.stdout,p.stderr):os.set_blocking(s.fileno(),False);sel.register(s,selectors.EVENT_READ)
        while sel.get_map() or p.poll() is None:
            if time.monotonic()-start>15:raise TimeoutError('owned compiler timeout')
            for k,_ in sel.select(.01):
                b=os.read(k.fileobj.fileno(),min(4096,32769-len(data)))
                if not b:sel.unregister(k.fileobj)
                else:
                    if len(data)+len(b)>32768:raise RuntimeError('compiler output limit')
                    data.extend(b)
        p.wait(timeout=1)
    except BaseException:
        if p.poll() is None:p.kill()
        p.wait(timeout=1);raise
    finally:
        sel.close();p.stdout.close();p.stderr.close()
    if p.returncode:raise RuntimeError('HARNESS COMPILE FAILURE, NOT PRODUCT RED: '+data.decode(errors='replace'))
    return data

class IngestStatus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(prefix='ingest-status-',dir=os.environ.get('INGEST_STATUS_ROOT'))
        cls.root=Path(cls.tmp.name);(cls.root/'bpf').mkdir()
        (cls.root/'bpf/libbpf.h').write_text(HEADER);(cls.root/'bpf/bpf.h').write_text('#include "libbpf.h"\n')
        (cls.root/'driver.c').write_text(C_SOURCE.replace('SHIM_PATH',str(ROOT/'crates/kargus-ebpf/src/c/bpf_shim.c')))
        bounded(['/usr/bin/clang','-shared','-fPIC','-D_GNU_SOURCE','-D__linux__','-std=c11','-Wall','-Wextra','-Werror','-I',str(cls.root),str(cls.root/'driver.c'),'-o',str(cls.root/'status.dylib')],ROOT)
        cls.lib=ctypes.CDLL(str(cls.root/'status.dylib'));cls.lib.status_context.argtypes=[ctypes.c_int];cls.lib.status_context.restype=ctypes.c_void_p
        cls.lib.kargus_bpf_get_drops.argtypes=[ctypes.c_void_p];cls.lib.kargus_bpf_get_drops.restype=ctypes.c_ulonglong
        cls.checked=getattr(cls.lib,'kargus_bpf_get_drops_checked',None)
        if cls.checked:cls.checked.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ulonglong)];cls.checked.restype=ctypes.c_int
        print('HOST_C_CONTROL '+json.dumps({'checked_api_present':bool(cls.checked),'branch':'actual Linux C on Darwin/fake libbpf','scratch_bytes':sum(p.stat().st_size for p in cls.root.rglob('*') if p.is_file())}))
    @classmethod
    def tearDownClass(cls):
        p=cls.root;cls.lib=None;cls.tmp.cleanup();print('HOST_C_CLEANUP '+json.dumps({'path':str(p),'removed':not p.exists()}))
    def query(self,mode,ctx_null=False,out_null=False):
        ctx=self.lib.status_context(mode);out=ctypes.c_ulonglong(999)
        if self.checked:status=self.checked(None if ctx_null else ctx,None if out_null else ctypes.byref(out))
        else:
            # Pre-repair API exposes no status; this actual call is the RED
            # reproduction of unknown becoming a successful numeric zero.
            out.value=self.lib.kargus_bpf_get_drops(None if ctx_null else ctx);status=0
        print('HOST_C_RESULT '+json.dumps({'mode':mode,'null_ctx':ctx_null,'null_out':out_null,'status':status,'value':out.value,'allocs':self.lib.status_allocs(),'frees':self.lib.status_frees()}))
        return status,out.value
    def test_checked_unknown_is_error_and_preserves_output(self):
        for mode in [1,2,3,4,5,6,9]:
            with self.subTest(mode=mode):
                status,value=self.query(mode);self.assertLess(status,0);self.assertEqual(value,999)
                if mode in [5,6]:self.assertEqual((self.lib.status_allocs(),self.lib.status_frees()),(1,1))
        for a,b in [(True,False),(False,True)]:
            with self.subTest(null_ctx=a,null_out=b):self.assertLess(self.query(0,a,b)[0],0)
    def test_measured_zero_sum_and_legacy_abi(self):
        for mode,expected in [(0,0),(8,11),(10,8589934604)]:
            with self.subTest(mode=mode):
                self.assertEqual(self.query(mode),(0,expected));self.assertEqual((self.lib.status_allocs(),self.lib.status_frees()),(1,1))
                ctx=self.lib.status_context(mode);self.assertEqual(self.lib.kargus_bpf_get_drops(ctx),expected)
        ctx=self.lib.status_context(5);self.assertEqual(self.lib.kargus_bpf_get_drops(ctx),0)
    def test_c_ring_errors_and_callback_forwarding(self):self.lib.status_context(0);self.assertEqual(self.lib.status_ring(),1)
    def test_native_calls_yield_between_batches(self):
        self.lib.status_context(0)
        for mode in (0, 1, 2):
            with self.subTest(mode=mode):
                self.assertEqual(self.lib.status_batch(mode), 1)


class BrokerTerminationStatus(unittest.TestCase):
    """Actual broker branch/tail on inert inputs; no daemon or Linux execution."""

    def test_requested_interrupt_and_real_failure_are_distinct(self):
        rustc = os.environ.get("RUSTC") or shutil.which("rustc")
        if not rustc:
            pinned = Path.home() / ".cargo/bin/rustc"
            rustc = str(pinned) if pinned.is_file() else None
        if not rustc:
            self.skipTest("Rust compiler unavailable; broker fragment NOT_RUN")
        source = (ROOT / "crates/kargus-obs/src/main.rs").read_text()
        start = source.index("        if let Err(e) = poll_res {")
        end = source.index("        if last_drop_sample", start)
        branch = source[start:end]
        tail_start = re.search(
            r"\blet\s+drop_count\s*=\s*observer\s*\.\s*query_drop_count\s*\(\s*\)",
            source,
        )
        self.assertIsNotNone(tail_start, "could not locate the formatted shutdown drop-count query")
        tail = source[tail_start.start():]
        signature = source[source.index("fn main()"):].splitlines()[0]
        accounting = (ROOT / "crates/kargus-obs/src/backpressure.rs").read_text()
        cursor_start = accounting.index("#[derive(Debug)]\npub struct KernelDropCursor")
        cursor_end = accounting.index("/// Comprehensive loss and ingress accounting ledger", cursor_start)
        cursor = accounting[cursor_start:cursor_end]
        # Deliberately inert error/observer/ledger doubles. Only the production
        # polling-error branch, main signature and termination tail are copied.
        # The shared production cursor is included too, rather than a test copy
        # of periodic/shutdown reconciliation or a replacement success stub.
        prefix = r'''
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering};
static RUNNING:AtomicBool=AtomicBool::new(true);
static QUIESCE_REQUESTED:AtomicBool=AtomicBool::new(false);
static EGRESS_DROPS:AtomicU64=AtomicU64::new(0);
mod kargus_ebpf {
    #[derive(Debug)] pub enum BpfObserverError { PollInterrupted, Other }
    impl std::fmt::Display for BpfObserverError {
        fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
            write!(f,"controlled {:?}",self)
        }
    }
}
struct Pool;
impl Pool { fn storage_bytes(&self)->usize {0} }
struct Observer { unknown:bool, count:u64 }
impl Observer {
    fn query_drop_count(&self)->Result<u64,std::io::Error> {
        if self.unknown { Err(std::io::Error::other("controlled unknown")) }
        else { Ok(self.count) }
    }
}
impl Drop for Observer { fn drop(&mut self){eprintln!("OBSERVER_DROPPED");} }
pub struct LossAccountingLedger {
    kernel_received:AtomicU64,kernel_drops:AtomicU64,
    kernel_drop_snapshot_records:AtomicU64,
    broker_validated:AtomicU64,broker_rejected:AtomicU64,
    observation_scope_excluded:AtomicU64,
    broker_queue_drops:AtomicU64,
    dedup_duplicates:AtomicU64,egress_sent:AtomicU64,egress_drops:AtomicU64,
    egress_rejected:AtomicU64,egress_abandoned:AtomicU64,egress_unknown:AtomicU64,
    mesh_egress_abandoned:AtomicU64,mesh_egress_unknown:AtomicU64
}
impl LossAccountingLedger {
    fn record_kernel_batch(&self,count:usize,drops:u64) {self.kernel_received.fetch_add(count as u64,Ordering::Relaxed);self.kernel_drops.fetch_add(drops,Ordering::Relaxed);}
    fn total_loss(&self)->u64 {0}
    fn is_broker_stage_accounting_closed(&self)->bool {true}
    fn is_local_egress_accounting_closed(&self)->bool {true}
    fn is_mesh_egress_accounting_closed(&self)->bool {true}
}
'''
        setup = r'''
 let mode=std::env::args().nth(1).unwrap();
 RUNNING.store(!mode.starts_with("stop_"),Ordering::SeqCst);
 QUIESCE_REQUESTED.store(mode.starts_with("quiesce_"),Ordering::SeqCst);
 let observer=Observer{unknown:mode.contains("unknown"),
     count:if mode.contains("regressed_since_last") {14} else {0}};
 let mut ingestion_failed=false;
 let _=std::hint::black_box(&mut ingestion_failed);
 let total_processed=1;let total_rejected=0;
 let mut kernel_drop_cursor=KernelDropCursor::new(if mode.contains("regressed") {10} else {0});
 let local_frame_pool:Option<Pool>=None;let mesh_frame_pool:Option<Pool>=None;
 let loss_ledger=LossAccountingLedger {
   kernel_received:AtomicU64::new(1),kernel_drops:AtomicU64::new(0),
   kernel_drop_snapshot_records:AtomicU64::new(0),
   broker_validated:AtomicU64::new(1),broker_rejected:AtomicU64::new(0),
   observation_scope_excluded:AtomicU64::new(0),
   broker_queue_drops:AtomicU64::new(0),
   dedup_duplicates:AtomicU64::new(0),egress_sent:AtomicU64::new(0),
   egress_drops:AtomicU64::new(0),
   egress_rejected:AtomicU64::new(0),egress_abandoned:AtomicU64::new(0),egress_unknown:AtomicU64::new(0),
   mesh_egress_abandoned:AtomicU64::new(0),mesh_egress_unknown:AtomicU64::new(0)
 };
 if mode.contains("regressed_since_last") {kernel_drop_cursor.record_sample(15,&loss_ledger).unwrap();}
 let mut iteration=0;
 loop {
   iteration+=1;
   let callback_cancelled=mode.contains("callback");
   let poll_res:Result<usize,kargus_ebpf::BpfObserverError>=
     if mode.contains("intr") && iteration==1 {Err(kargus_ebpf::BpfObserverError::PollInterrupted)}
     else if mode.contains("error") {Err(kargus_ebpf::BpfObserverError::Other)}
     else {Ok(0)};
'''
        adapted = prefix + cursor + signature + "\n" + setup + branch + "break; }\n" + tail
        cases = {
            "clean": True,
            "error": False,
            "unknown": False,
            "error_unknown": False,
            "stop_intr": True,
            "intr_running": False,
            "quiesce_intr": True,
            "quiesce_error": False,
            "stop_error": False,
            "stop_intr_unknown": False,
            "stop_clean": True,
            "stop_callback_error": True,
            "callback_error_running": False,
            "stop_callback_error_unknown": False,
            "regressed": False,
            "regressed_since_last": False,
        }
        with tempfile.TemporaryDirectory(
            prefix="broker-status-", dir=os.environ.get("INGEST_STATUS_ROOT")
        ) as scratch:
            scratch = Path(scratch)
            src = scratch / "control.rs"
            src.write_text(adapted)
            binary = scratch / "control"
            bounded([rustc, "--edition=2021", "-Dwarnings", str(src), "-o", str(binary)], ROOT)
            for mode, clean in cases.items():
                with self.subTest(mode=mode):
                    result = subprocess.run(
                        [str(binary), mode], capture_output=True, timeout=3
                    )
                    self.assertLessEqual(len(result.stdout) + len(result.stderr), 32768)
                    output = result.stderr.decode()
                    print("BROKER_STATUS_RESULT " + json.dumps({
                        "mode": mode, "exit_code": result.returncode,
                        "expected_clean": clean,
                        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
                        "fragment_sha256": hashlib.sha256(adapted.encode()).hexdigest(),
                    }))
                    self.assertEqual(result.returncode, 0 if clean else 1)
                    self.assertEqual("Terminated Cleanly" in output, clean)
                    self.assertEqual(output.count("OBSERVER_DROPPED"), 1)
                    self.assertIn("Kernel Drop Scope: broker aggregate-sampling interval", output)
                    self.assertIn("pinned-probe lifetime NOT QUALIFIED", output)
                    self.assertIn("Broker Accounting Closed: " + str(clean).lower(), output)
                    if not clean:
                        self.assertIn("UNKNOWN", output)
                    if mode.startswith("regressed"):
                        self.assertIn("kernel drop counter regressed", output)
                        self.assertIn("Kernel Drops: UNKNOWN (observed minimum " +
                                      ("5" if mode.endswith("since_last") else "0") + ")", output)

if __name__=='__main__':unittest.main(verbosity=2)
