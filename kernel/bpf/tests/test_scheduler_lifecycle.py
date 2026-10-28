"""Execute production scheduler lifecycle bodies with controlled target tasks.

This proves field selection and thread-group filtering, not verifier acceptance
or a live kernel attachment. Native Linux checks are separate mandatory gates.
"""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'kernel/bpf/src/kargus_lsm_exec.bpf.c'


class SchedulerLifecycleTests(unittest.TestCase):
    def test_actual_target_anchors_and_final_group_exit(self):
        source = SOURCE.read_text()
        marker = '/* SN-OBS: scheduler lifecycle observation'
        modern = marker in source
        body = source[source.index(marker):] if modern else source[source.index('/*\n * In-Kernel eBPF LSM Probe: task_alloc'):]
        adapters = '' if modern else r'''
static struct task_struct *controlled_current;
static uint64_t bpf_get_current_cgroup_id(void){return 4;}
static uint64_t bpf_get_current_pid_tgid(void){return 3ULL<<32;}
static uint64_t bpf_get_current_uid_gid(void){return 501ULL|(1000ULL<<32);}
static void *bpf_get_current_task(void){return controlled_current;}
static long bpf_get_current_comm(void *p,uint32_t n){memset(p,0,n);memcpy(p,"parent",6);return 0;}
static uint32_t lookup_hierarchical_denied_flags(uint32_t *u){*u=0;return 0;}
static uint64_t kargus_global_drops=17;
'''
        wrappers = '' if modern else r'''
static int kargus_sched_process_fork(struct task_struct *p,struct task_struct *c){controlled_current=p;return kargus_task_alloc(c,0,0);}
static int kargus_sched_process_exit(struct task_struct *t){controlled_current=t;return kargus_task_free(t);}
'''
        prefix = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include "kargus_bpf_common.h"
typedef uint64_t __u64;
typedef uint32_t __u32;
#define __always_inline inline __attribute__((always_inline))
#define SEC(x)
#define BPF_PROG(name, ...) name(__VA_ARGS__)
#define READ1(s,a) ((s)?(s)->a:(typeof((s)->a))0)
#define READ2(s,a,b) ((s)&&(s)->a?(s)->a->b:(typeof((s)->a->b))0)
#define READ3(s,a,b,c) ((s)&&(s)->a&&(s)->a->b?(s)->a->b->c:(typeof((s)->a->b->c))0)
#define READ4(s,a,b,c,d) ((s)&&(s)->a&&(s)->a->b&&(s)->a->b->c?(s)->a->b->c->d:(typeof((s)->a->b->c->d))0)
#define SELECT(_1,_2,_3,_4,F,...) F
#define BPF_CORE_READ(s,...) SELECT(__VA_ARGS__,READ4,READ3,READ2,READ1)(s,__VA_ARGS__)
#define BPF_CORE_READ_INTO(d,s,a) (memcpy((d),&(s)->a,sizeof((s)->a)),0)
struct kn {uint64_t id;}; struct cg {struct kn *kn;};
struct css {struct cg *dfl_cgrp;};
struct ns {uint32_t inum;};struct mnt {struct ns ns;};struct nsp {struct mnt *mnt_ns;};
struct uid {uint32_t val;};struct cred {struct uid uid,gid;};
struct atomic {int counter;};struct signal_struct {struct atomic live;};
struct task_struct {uint64_t start_boottime;uint32_t pid,tgid;struct task_struct *group_leader,*real_parent;struct css *cgroups;struct nsp *nsproxy;struct cred *real_cred;struct signal_struct *signal;int exit_code;char comm[16];};
static int kargus_events,kargus_drops;static struct kargus_event_record event;
static struct kargus_drop_stats drops={.total_drops=17};static int submitted;
static uint64_t bpf_ktime_get_boot_ns(void){return 999999;}
static void *bpf_ringbuf_reserve(void*m,uint64_t n,uint64_t f){(void)m;(void)n;(void)f;memset(&event,0xa5,sizeof(event));return &event;}
static void bpf_ringbuf_submit(void*r,uint64_t f){(void)r;(void)f;submitted++;}
static void *bpf_map_lookup_elem(void*m,const void*k){(void)m;(void)k;return &drops;}
static void record_telemetry_drop(uint64_t t){(void)t;}
'''
        suffix = r'''
int main(void){
 struct kn pk={.id=4},ck={.id=9};struct cg pcg={&pk},ccg={&ck};struct css pcs={&pcg},ccs={&ccg};
 struct mnt pm={{42}},cm={{87}};struct nsp pns={&pm},cns={&cm};struct cred pcred={{501},{1000}},ccred={{77},{88}};struct signal_struct sig={{1}};
 struct task_struct p={.start_boottime=100,.pid=3,.tgid=3,.cgroups=&pcs,.nsproxy=&pns,.real_cred=&pcred,.signal=&sig};p.group_leader=&p;p.real_parent=&p;strcpy(p.comm,"parent");
 struct task_struct c={.start_boottime=200,.pid=5,.tgid=5,.cgroups=&ccs,.nsproxy=&cns,.real_cred=&ccred,.signal=&sig,.real_parent=&p};c.group_leader=&c;strcpy(c.comm,"child");
 kargus_sched_process_fork(&p,&c);assert(submitted==1);assert(event.anchor.pidfd_birth_nsec==100);assert(event.anchor.host_pid==3);assert(event.uid==501);assert(event.dropped_counter==17);
 assert(event.lifecycle_payload.child_anchor.pidfd_birth_nsec==200);assert(event.lifecycle_payload.child_anchor.mnt_ns_id==87);assert(event.lifecycle_payload.child_anchor.host_pid==5);assert(event.lifecycle_payload.new_uid==77);assert(event.lifecycle_payload.new_gid==88);assert(*(uint64_t*)event.lifecycle_payload.child_anchor.cgroup_uuid==9);
 struct task_struct worker=c;worker.pid=6;worker.start_boottime=300;worker.group_leader=&c;
 kargus_sched_process_fork(&c,&worker);assert(submitted==1); /* Thread creation is not a new process lifetime. */
 kargus_sched_process_exit(&c);assert(submitted==1); /* Leader exits with worker still alive. */
 sig.live.counter=0;kargus_sched_process_exit(&worker);assert(submitted==2);assert(event.anchor.host_pid==5);assert(event.anchor.pidfd_birth_nsec==200);assert(event.anchor.mnt_ns_id==87);assert(event.uid==77);assert(event.lifecycle_payload.lifecycle_subtype==KARGUS_LIFECYCLE_EXIT);assert(event.payload_len==sizeof(struct kargus_lifecycle_payload_raw));
 c.nsproxy=NULL;kargus_sched_process_fork(&p,&c);assert(submitted==3);assert(event.lifecycle_payload.child_anchor.mnt_ns_id==0); /* Never invent identity. */
 return 0;
}
'''
        compiler = shutil.which('clang')
        self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix='kargus-sched-oracle-') as scratch:
            src = Path(scratch)/'oracle.c'; binary = Path(scratch)/'oracle'
            src.write_text(prefix+adapters+body+wrappers+suffix)
            cmd=[compiler,'-std=gnu11','-O2','-Wall','-Wextra','-Werror','-Ikernel/bpf/include',str(src),'-o',str(binary)]
            built=subprocess.run(cmd,cwd=ROOT,capture_output=True,text=True,timeout=30)
            self.assertEqual(built.returncode,0,built.stderr)
            ran=subprocess.run([str(binary)],capture_output=True,text=True,timeout=3)
            self.assertEqual(ran.returncode,0,ran.stderr)
            print('SCHEDULER_ORACLE '+json.dumps({'compile_exit':built.returncode,'exit':ran.returncode,'scope':'controlled production-body execution, no kernel claim'}))

if __name__=='__main__':
    unittest.main()
